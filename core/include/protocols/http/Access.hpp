#pragma once

#include "fs/Fwd.hpp"
#include "rbac/identities/Fwd.hpp"
#include "rbac/Fwd.hpp"
#include "protocols/ws/Fwd.hpp"
#include "share/Fwd.hpp"
#include "storage/Fwd.hpp"

#include <boost/beast/http.hpp>

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>

namespace vh::share {
    struct ResolvedTarget;
}

// Authentication and authorization for every HTTP lane (/preview*, /download*, /upload/text, /upload/content). One place maps a
// route's need onto RBAC: human sessions through rbac::resolver::Vault, share sessions through
// share::TargetResolver. Nothing here trusts the client about capability; handlers only see resolved targets.
namespace vh::protocols::http::access {

using Params = std::unordered_map<std::string, std::string>;
using Request = boost::beast::http::request<boost::beast::http::string_body>;

// Typed failures, mapped to HTTP status by the router (never by string matching).
struct Unauthorized final : std::runtime_error { using std::runtime_error::runtime_error; };  // 401
struct Forbidden final : std::runtime_error { using std::runtime_error::runtime_error; };     // 403
struct NotFound final : std::runtime_error { using std::runtime_error::runtime_error; };      // 404
struct LinkUnavailable final : std::runtime_error { using std::runtime_error::runtime_error; };  // 404, direct links
// A link that opens, but on its page: it asks for a confirmed address, or has something else to offer than a download.
struct OpensOnItsPage final : std::runtime_error { using std::runtime_error::runtime_error; };   // 303, direct links
struct TooManyRequests final : std::runtime_error { using std::runtime_error::runtime_error; };  // 429
struct BadRequest final : std::runtime_error { using std::runtime_error::runtime_error; };    // 400

enum class Need {
    Preview,    // lossy server renders only (human: Read; share: Preview)
    Download,   // original bytes or full-fidelity derivatives (human: Read [+List for dirs]; share: Download)
    Overwrite,  // replace an existing file's content (human: Overwrite; shares: not supported)
    List        // a directory's entries (human: List; share: List)
};

enum class Expect { File, Directory, Any };

struct Caller {
    std::shared_ptr<ws::Session> session;
    bool share{false};
    // Direct links: who is downloading (link, address and browser). Their share sessions are renewed under them, and a
    // download that continues hours later is still the same one. Empty: the share session says who it is.
    std::string shareClient{};
};

struct ShareContext {
    std::shared_ptr<share::Manager> manager;
    std::shared_ptr<share::TargetResolver> resolver{};
    std::shared_ptr<share::Principal> principal;
    std::shared_ptr<share::ResolvedTarget> resolved{};
    std::string sharePath;   // path as the share recipient addressed it
    std::string client{};    // Caller::shareClient
    std::string_view downloadEvent{"share.download.http"};  // what its downloads are called in the audit trail
};

struct Target {
    std::shared_ptr<storage::Engine> engine;
    std::shared_ptr<fs::model::Entry> entry;
    std::shared_ptr<fs::model::File> file;  // null for directories
    uint32_t vaultId{};
    std::string vaultPath;                  // normalized vault-relative path
    std::optional<ShareContext> share;
};

[[nodiscard]] Params parseQuery(std::string_view target);
[[nodiscard]] bool isShareLane(const Params& params);

// The device listener's HTTP lanes authenticate by the connection's client key, never by a cookie: while a scope is
// alive on a thread, every request that thread serves is the device's principal (a Device ws::Session holding the
// canonical user), and the share lanes (?share=1) are refused.
class DevicePrincipalScope {
public:
    explicit DevicePrincipalScope(std::shared_ptr<ws::Session> principal);
    ~DevicePrincipalScope();
    DevicePrincipalScope(const DevicePrincipalScope&) = delete;
    DevicePrincipalScope& operator=(const DevicePrincipalScope&) = delete;

    [[nodiscard]] static const std::shared_ptr<ws::Session>* current() noexcept;

private:
    std::shared_ptr<ws::Session> principal_;
    const std::shared_ptr<ws::Session>* previous_;
};

// A visitor of a share link who came to a linked server (protocols/proxy/Home.cpp): while a scope is alive on a thread, the
// ?share=1 requests that thread serves are this session's, and no cookie is looked at. Any other request is nobody's.
class ShareVisitorScope {
public:
    explicit ShareVisitorScope(std::shared_ptr<ws::Session> visitor);
    ~ShareVisitorScope();
    ShareVisitorScope(const ShareVisitorScope&) = delete;
    ShareVisitorScope& operator=(const ShareVisitorScope&) = delete;

private:
    std::shared_ptr<ws::Session> visitor_;
    const std::shared_ptr<ws::Session>* previous_;
};

// Resolves the session behind the request's cookie (`refresh`, or `share_refresh` on the ?share=1 lane), or the
// device principal in scope.
[[nodiscard]] Caller authenticate(const Request& req, const Params& params);

// The caller behind a direct download link (GET /download/link?t=<token>), without a cookie. The token is the link's
// public one: a share session is opened for it and reused for the same client, so resumed and parallel requests stay one
// logical download. For an email-validated link it is the session of somebody who confirmed their address on its page.
// Every refusal is LinkUnavailable (unknown, expired, revoked, sharing off): one answer, no oracle. A link that is open but
// can't be downloaded like that is OpensOnItsPage, which its page tells whoever has it anyway.
// `front`: the linked server the visitor came to, by node id; the link has to be given to it.
[[nodiscard]] Caller authenticateDirectLink(const Request& req, const std::string& token,
                                            const std::optional<std::string>& front = std::nullopt);

// The linked server whose link the page of this ?share=1 request was opened with, and what it is known by there. nullptr when
// the link is this server's own, or the request is nobody's.
[[nodiscard]] std::shared_ptr<const ws::Through> throughOf(const Request& req);

// Whether a visitor of one of this server's own links asks, who came to this server for it.
[[nodiscard]] bool isOwnShare(const Request& req);

// Who is asking for a link, as this node's own proxy names them.
[[nodiscard]] std::string visitorAddress(const Request& req);

// The package behind its download (GET /download/package?t=<token>), as its vault's root with the visitor's share
// context: what is in it is share::packages' to say. The token is the package's public one where whoever has the link may
// open it, else the session of somebody who confirmed their address. Every refusal is LinkUnavailable, as above.
[[nodiscard]] Target authenticatePackage(const Request& req, const std::string& token);

// Resolves the addressed entry and enforces `need`. Throws Unauthorized/Forbidden/NotFound/BadRequest.
[[nodiscard]] Target resolve(const Caller& caller, const Params& params, Need need, Expect expect = Expect::File);
[[nodiscard]] Target resolvePath(const Caller& caller, uint32_t vaultId, const std::string& path, Need need,
                                 Expect expect = Expect::File);
// The same human resolution for a caller that isn't an HTTP session (`vh fs`, whose user comes from the CLI socket's
// peer credentials): one evaluator, one path normalization, one no-existence-oracle rule for every surface.
[[nodiscard]] Target resolveUserPath(const std::shared_ptr<rbac::identities::User>& user, uint32_t vaultId,
                                     const std::string& path, Need need, Expect expect = Expect::File);
// A new file at the addressed path (the create-only form of PUT /upload/content, `If-None-Match: *`): human callers
// only, Write on the path itself, as an upload needs. Refuses the vault root and paths that escape the vault.
// `entry`/`file` are whatever exists there now (null when nothing does): the caller decides what that means.
[[nodiscard]] Target resolveCreate(const Caller& caller, const Params& params);

// Throws Forbidden unless `user` holds `action` on `vaultPath` (normalized) in the engine's vault.
void requireUser(const std::shared_ptr<rbac::identities::User>& user, const std::shared_ptr<storage::Engine>& engine,
                 const std::filesystem::path& vaultPath, rbac::permission::vault::FilesystemAction action);

// Human directory archives: every child must be readable (and directories listable).
void requireHumanChild(const Caller& caller, const Target& root, const std::shared_ptr<fs::model::Entry>& child);

// Share accounting, coalesced so a media player's range requests don't write the database on every request:
// one audit event (and, for downloads, one max_downloads unit) per share session, file generation and kind of
// access within a window. Returns false when a new download would exceed the link's max_downloads.
// `goesOn`, for a download whose range starts later than the first byte: whether it goes on with one that is on record
// (share::transfers::Tracker), and so isn't another one. Asked once the window is over.
[[nodiscard]] bool recordShareAccess(const Target& target, std::string_view eventType, bool countsAsDownload,
                                     std::optional<uint64_t> bytes, const std::function<bool()>& goesOn = {});

// For StreamResponse::mayContinue of a share's download: false once its link was revoked, disabled or rotated, or sharing
// was switched off. An expiry that passes meanwhile lets it finish. While it runs, it keeps the visitor's session alive,
// so that a download that breaks off after hours can go on. Empty for a target that isn't a share's.
[[nodiscard]] std::function<bool()> shareDownloadGuard(const Target& target);
// Human access audit (log channel), coalesced the same way.
void recordHumanAccess(const Caller& caller, const Target& target, std::string_view eventType);

void clearCachesForTesting();

}
