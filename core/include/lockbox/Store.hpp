#pragma once

#include "lockbox/Types.hpp"

#include <cstdint>
#include <ctime>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// Persistence of lockbox rows (migration 175). The Postgres implementation is makeQueryStore(); tests use fakes
// (tests/helpers/lockbox_fakes.hpp). Every transition is a compare-and-set on the row's state, so two racing callers
// never both move one lockbox.
namespace vh::lockbox {

// What lockbox.create writes (the row starts `open`).
struct NewLockbox {
    uint32_t owner_id{};
    std::string title{};
    std::string template_json{};
    Sha256 template_sha256{};
    std::string token_lookup_id{};
    std::vector<uint8_t> token_hash{};
    OpenerKind opener_kind{OpenerKind::Console};
    std::optional<uint32_t> opener_device_id{};
    std::optional<std::string> opener_wrap{};
    Sha256 opener_key_sha256{};
    std::time_t created_at{};
    std::time_t expires_at{};
};

// open → sealed: the submitter's facts at seal time.
struct SealInput {
    std::string id{};
    std::time_t sealed_at{};
    std::time_t sealed_until{};
    std::optional<std::string> submitter_address{};
    std::optional<std::string> submitter_user_agent{};
};

class Store {
public:
    virtual ~Store() = default;

    virtual Lockbox insert(const NewLockbox& row) = 0;
    [[nodiscard]] virtual std::optional<Lockbox> get(const std::string& id) = 0;
    [[nodiscard]] virtual std::optional<Lockbox> getByLookupId(const std::string& lookupId) = 0;
    // Newest first.
    [[nodiscard]] virtual std::vector<Lockbox> listForOwner(uint32_t ownerId) = 0;
    [[nodiscard]] virtual std::vector<Lockbox> listAll() = 0;
    // The owner's open and sealed rows.
    [[nodiscard]] virtual uint64_t countLive(uint32_t ownerId) = 0;
    // UPDATE … SET state = 'sealed' WHERE state = 'open' AND expires_at > sealed_at: the one atomic open → sealed.
    // nullopt when no row changed (already sealed, closed, past its expiry, or gone).
    virtual std::optional<Lockbox> seal(const SealInput& input) = 0;
    // Moves `id` to `to` when its state is one of `from` (closed_at = `at` when `to` is terminal). nullopt otherwise.
    virtual std::optional<Lockbox> transition(const std::string& id, const std::vector<State>& from, State to,
                                              std::time_t at) = 0;
    // Every open row past expires_at and sealed row past sealed_until becomes `expired` (closed_at = now). Returns them.
    virtual std::vector<Lockbox> expireDue(std::time_t now) = 0;
    // Every sealed row becomes `lost` (closed_at = at): the daemon started without their envelopes. Returns them.
    virtual std::vector<Lockbox> markAllSealedLost(std::time_t at) = 0;
    // Deletes `id` when its state is terminal; false otherwise (or when it is gone).
    virtual bool removeTerminal(const std::string& id) = 0;
};

// The Postgres store (db::query::lockbox::Lockbox).
[[nodiscard]] std::shared_ptr<Store> makeQueryStore();

}
