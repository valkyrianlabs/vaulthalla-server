#pragma once

#include "lockbox/Fwd.hpp"
#include "lockbox/Types.hpp"

#include <cstdint>
#include <ctime>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Lockbox's domain (design/core/lockbox.md): every lockbox.* command is one call here; the ws layer only parses the
// payload, names the caller and serializes the result. Refusals are ops:: errors:
//
//   ops::NotFound                  an unknown id (or one the caller may not see), an unknown or malformed token
//   ops::Denied                    the account lacks admin.lockbox.use / manage_all, the session may not create that
//                                  opener kind, or it is not the lockbox's opener (collect)
//   ops::Refused(code)             lockbox_disabled            lockbox.enabled is off (create, public open/submit)
//                                  lockbox_template_invalid    the template breaks a limit (Template.hpp)
//                                  lockbox_opener_invalid      bad key_sha256, or wrap missing/present/too long
//                                  lockbox_expiry_invalid      expires_in_seconds outside 1..max_expiry_days
//                                  lockbox_limit_reached       max_active_per_user open or sealed lockboxes
//                                  lockbox_envelope_invalid    not base64 or not a valid LBX1 envelope for it
//                                  lockbox_closed              submit/revoke on a lockbox no longer open (or live)
//                                  lockbox_not_sealed          collect/purge on a lockbox that is not sealed
//                                  lockbox_lost                sealed, but its envelope is gone (now `lost`)
//                                  lockbox_not_terminal        delete on an open or sealed lockbox
//
// Expiry is lazy: every call settles the rows it touches (open past expires_at, sealed past sealed_until: wiped and
// `expired`; sealed with no envelope in memory: `lost`), and list/create settle every due row first.
namespace vh::lockbox {

// Who is asking, as the ws layer knows it. A device session (`device_id`: its devices row) acts as its user; a console
// session has no device id.
struct Caller {
    uint32_t user_id{};
    std::optional<uint32_t> device_id{};

    [[nodiscard]] bool isDevice() const noexcept { return device_id.has_value(); }
};

struct OpenerInput {
    OpenerKind kind{OpenerKind::Console};
    std::string key_sha256{};             // 64 hex digits: SHA-256 of the 65-byte recipient public key
    std::optional<std::string> wrap{};    // console only: the wrapped private key, printable ASCII, at most 4 KiB
};

struct CreateRequest {
    std::string template_json{};
    OpenerInput opener{};
    std::optional<int64_t> expires_in_seconds{};  // absent: lockbox.default_expiry_days
};

// The console path of the link: `/lockbox#<token>`. The creator appends `.<base64url recipient key>` and its origin.
inline constexpr std::string_view kPublicLockboxPath = "/lockbox#";

struct CreateResult {
    Lockbox lockbox{};
    std::string public_token{};      // the only time the plaintext token is returned
    std::string public_url_path{};   // kPublicLockboxPath + public_token
};

enum class ListScope { Own, All };

struct PublicOpenResult {
    std::string lockbox_id{};
    State state{State::Open};
    std::time_t expires_at{};
    std::optional<std::string> template_json{};  // only while open
};

struct PublicSubmitRequest {
    std::string token{};
    std::string envelope_base64{};               // standard alphabet, padded
    std::optional<std::string> client_address{}; // Session::clientAddress (the forwarded client, not the proxy)
    std::optional<std::string> user_agent{};
};

struct PublicSubmitResult {
    std::string lockbox_id{};
    std::time_t sealed_at{};
};

struct CollectResult {
    Lockbox lockbox{};
    std::string envelope_base64{};
};

// The seam for the ws push: called after every state change Manager makes (create, seal, purge, revoke, expire,
// lost), with the row as it is now. The ws layer sends lockbox.changed {lockbox_id, state} to every signed-in session
// of lockbox.owner_id.
class Observer {
public:
    virtual ~Observer() = default;
    virtual void changed(const Lockbox& lockbox) = 0;
};

// The seam for the tamper-evident trail (audit::record): one event per lockbox.create, .seal, .collect, .purge,
// .revoke, .expire and .lost. Titles may appear; values never can (Manager never has them).
struct AuditEvent {
    std::string action{};                     // "lockbox.create", "lockbox.seal", …
    std::string lockbox_id{};
    uint32_t owner_id{};
    std::string title{};
    std::optional<uint32_t> actor_user_id{};  // absent for the public submitter and the node itself (expire, lost)
    std::optional<uint32_t> actor_device_id{};
    std::optional<std::string> client_address{};  // lockbox.seal: the submitter's address
};

class AuditSink {
public:
    virtual ~AuditSink() = default;
    virtual void record(const AuditEvent& event) = 0;
};

struct ManagerOptions {
    bool enabled{true};
    std::time_t default_expiry_seconds{7 * 86400};
    std::time_t max_expiry_seconds{30 * 86400};
    std::time_t sealed_retention_seconds{7 * 86400};
    uint32_t max_active_per_user{100};
    std::function<std::time_t()> clock{[] { return std::time(nullptr); }};
    // Null: the hooks installed with Manager::installHooks. A hook that throws is logged; the operation stands.
    std::shared_ptr<Observer> observer{};
    std::shared_ptr<AuditSink> audit{};

    // lockbox.* from config::Registry.
    [[nodiscard]] static ManagerOptions fromConfig();
};

class Manager {
public:
    // The daemon's: the Postgres store, the default authorizer, SealedStore::instance(), options from config.
    Manager();
    Manager(std::shared_ptr<Store> store, std::shared_ptr<Authorizer> authorizer, SealedStore& sealed,
            ManagerOptions options = {});

    // The process-wide observer and audit sink every Manager without its own uses (the ws layer installs them once).
    static void installHooks(std::shared_ptr<Observer> observer, std::shared_ptr<AuditSink> audit);

    // ---- management (signed-in console or device session; never a share session, never MCP)

    [[nodiscard]] CreateResult create(const Caller& caller, const CreateRequest& request);
    // Metadata only (no template, no wrap). All: admin.lockbox.manage_all.
    [[nodiscard]] std::vector<Lockbox> list(const Caller& caller, ListScope scope);
    // With the template; opener_wrap only for the owner.
    [[nodiscard]] Lockbox get(const Caller& caller, const std::string& id);
    // Owner and matching opener only. Does not wipe.
    [[nodiscard]] CollectResult collect(const Caller& caller, const std::string& id);
    // Owner: sealed → collected; wipes.
    Lockbox purge(const Caller& caller, const std::string& id);
    // Owner or manage_all: open or sealed → revoked; wipes.
    Lockbox revoke(const Caller& caller, const std::string& id);
    // Owner or manage_all: deletes a row in a terminal state.
    void remove(const Caller& caller, const std::string& id);

    // ---- public (/ws/lockbox)

    [[nodiscard]] PublicOpenResult publicOpen(std::string_view token);
    // Validates the envelope, holds it, then the one atomic open → sealed; refused (and dropped) when no row changed.
    [[nodiscard]] PublicSubmitResult publicSubmit(const PublicSubmitRequest& request);

    // ---- daemon start: every sealed row lost its envelope with the last process. Returns how many.
    std::size_t markSealedAsLostAtStartup();

private:
    std::shared_ptr<Store> store_;
    std::shared_ptr<Authorizer> authorizer_;
    SealedStore* sealed_;
    ManagerOptions options_;

    [[nodiscard]] std::time_t now() const;
    void requireUse(const Caller& caller) const;
    // The row as it is after lazy expiry; nullopt when gone.
    [[nodiscard]] std::optional<Lockbox> settled(const std::string& id, std::time_t now);
    [[nodiscard]] Lockbox settle(Lockbox row, std::time_t now);
    void settleAllDue(std::time_t now);
    // The row when the caller owns it (with Use) or holds manage_all (when `allowManager`); NotFound otherwise.
    [[nodiscard]] Lockbox visible(const Caller& caller, const std::string& id, bool allowManager, std::time_t now);
    void changed(const Lockbox& row) const;
    void audit(const char* action, const Lockbox& row, const Caller* caller,
               std::optional<std::string> clientAddress = std::nullopt) const;
};

}
