#include "protocols/http/Access.hpp"

#include "auth/identity/Gate.hpp"

#include "auth/session/Manager.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "rbac/identities/User.hpp"
#include "log/Registry.hpp"
#include "log/Redact.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "protocols/cookie.hpp"
#include "protocols/http/AccessHooks.hpp"
#include "protocols/ws/CookiePolicy.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "rbac/PolicyEpoch.hpp"
#include "rbac/fs/Visibility.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/Vault.hpp"
#include "runtime/Deps.hpp"
#include "share/Manager.hpp"
#include "share/Packages.hpp"
#include "share/Principal.hpp"
#include "share/RateLimiter.hpp"
#include "share/Session.hpp"
#include "share/Scope.hpp"
#include "share/TargetResolver.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/model/Vault.hpp"

#include <sodium.h>

#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <limits>
#include <future>
#include <mutex>
#include <tuple>
#include <utility>

namespace vh::protocols::http::access {

namespace {

using Clock = std::chrono::steady_clock;
using FsAction = rbac::permission::vault::FilesystemAction;

constexpr auto kPrincipalTtl = std::chrono::seconds(15);
constexpr auto kAuditWindow = std::chrono::minutes(30);
constexpr auto kKeepSessionEvery = std::chrono::minutes(5);
constexpr auto kGuardRetry = std::chrono::seconds(15);

[[nodiscard]] std::string digest(const std::string_view value) {
    std::array<unsigned char, crypto_generichash_BYTES> out{};
    crypto_generichash(out.data(), out.size(), reinterpret_cast<const unsigned char*>(value.data()), value.size(),
                       nullptr, 0);
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(out.size() * 2);
    for (const auto b : out) {
        hex.push_back(kHex[b >> 4]);
        hex.push_back(kHex[b & 0x0f]);
    }
    return hex;
}

struct CachedPrincipal {
    std::shared_ptr<share::Principal> principal;
    Clock::time_point at;
    uint64_t epoch{};
};

std::mutex& cacheMutex() {
    static std::mutex m;
    return m;
}

std::unordered_map<std::string, CachedPrincipal>& principals() {
    static std::unordered_map<std::string, CachedPrincipal> map;
    return map;
}

std::unordered_map<std::string, Clock::time_point>& recentAccess() {
    static std::unordered_map<std::string, Clock::time_point> map;
    return map;
}

// Share accounting decisions, single-flight per key: concurrent first requests for the same logical download wait
// for (and share) the one atomic max_downloads decision instead of each assuming it was counted.
struct ShareAccessSlot {
    Clock::time_point at;
    std::shared_future<bool> allowed;
};

std::unordered_map<std::string, ShareAccessSlot>& shareAccess() {
    static std::unordered_map<std::string, ShareAccessSlot> map;
    return map;
}

void pruneLocked(const Clock::time_point now) {
    auto& access = recentAccess();
    if (access.size() > 4096)
        std::erase_if(access, [now](const auto& item) { return now - item.second > kAuditWindow; });
    auto& cached = principals();
    if (cached.size() > 4096)
        std::erase_if(cached, [now](const auto& item) { return now - item.second.at > kPrincipalTtl; });
    auto& shares = shareAccess();
    if (shares.size() > 4096)
        std::erase_if(shares, [now](const auto& item) { return now - item.second.at > kAuditWindow; });
}

// True the first time `key` is seen within the window (and records it).
[[nodiscard]] bool firstInWindow(const std::string& key) {
    const auto now = Clock::now();
    std::scoped_lock lock(cacheMutex());
    pruneLocked(now);
    auto& access = recentAccess();
    if (const auto it = access.find(key); it != access.end() && now - it->second < kAuditWindow) return false;
    access[key] = now;
    return true;
}



[[nodiscard]] std::string urlDecode(const std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (std::size_t i = 0; i < value.size(); ++i) {
        const char c = value[i];
        if (c == '%') {
            if (i + 2 >= value.size()) throw BadRequest("Invalid percent-encoding in URL");
            unsigned int byte = 0;
            const auto [ptr, ec] = std::from_chars(value.data() + i + 1, value.data() + i + 3, byte, 16);
            if (ec != std::errc{} || ptr != value.data() + i + 3) throw BadRequest("Invalid percent-encoding in URL");
            out.push_back(static_cast<char>(byte));
            i += 2;
        } else if (c == '+') {
            out.push_back(' ');
        } else {
            out.push_back(c);
        }
    }
    return out;
}

[[nodiscard]] uint32_t parseVaultId(const Params& params) {
    const auto it = params.find("vault_id");
    if (it == params.end() || it->second.empty()) throw BadRequest("Missing required parameter: vault_id");
    uint32_t value = 0;
    const auto& raw = it->second;
    const auto [ptr, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), value);
    if (ec != std::errc{} || ptr != raw.data() + raw.size()) throw BadRequest("Invalid numeric parameter: vault_id");
    return value;
}

[[nodiscard]] std::string pathParam(const Params& params) {
    const auto it = params.find("path");
    return it == params.end() || it->second.empty() ? std::string{"/"} : it->second;
}

// `entry=<id>` (#327): the console addresses files by their opaque entry id, so names and paths stay out of URLs and
// therefore out of proxy access logs and browser history. Present -> the id; absent -> nullopt; malformed -> 400.
[[nodiscard]] std::optional<uint32_t> entryParam(const Params& params) {
    const auto it = params.find("entry");
    if (it == params.end()) return std::nullopt;
    if (params.contains("path")) throw BadRequest("Address a file by either entry or path, not both");
    uint32_t value = 0;
    const auto& raw = it->second;
    const auto [ptr, ec] = std::from_chars(raw.data(), raw.data() + raw.size(), value);
    if (raw.empty() || ec != std::errc{} || ptr != raw.data() + raw.size() || value == 0)
        throw BadRequest("Invalid numeric parameter: entry");
    return value;
}

// The vault path of entry `id` when it belongs to `vaultId`, else nullopt. Entry ids are database integers: one past
// their range names nothing (it used to reach the query and fail there, a 500).
[[nodiscard]] std::optional<std::string> entryVaultPath(const uint32_t id, const uint32_t vaultId) {
    if (id > static_cast<uint32_t>(std::numeric_limits<int32_t>::max())) return std::nullopt;
    const auto& cache = runtime::Deps::get().fsCache;
    const auto entry = cache ? cache->getEntryById(id) : nullptr;
    if (!entry || !entry->vault_id || static_cast<uint32_t>(*entry->vault_id) != vaultId) return std::nullopt;
    return entry->path.string();
}

[[nodiscard]] std::shared_ptr<share::Principal> sharePrincipal(const Caller& caller,
                                                               const std::shared_ptr<share::Manager>& manager) {
    const auto& session = caller.session;
    const auto token = session->shareSessionToken();
    if (token.empty()) throw Unauthorized("Share session token is missing");

    const auto key = digest(token);
    const auto now = Clock::now();
    const auto epoch = rbac::policyEpoch();
    {
        std::scoped_lock lock(cacheMutex());
        if (const auto it = principals().find(key); it != principals().end() && it->second.epoch == epoch &&
                                                    now - it->second.at < kPrincipalTtl && it->second.principal &&
                                                    it->second.principal->isActive(std::time(nullptr))) {
            session->setSharePrincipal(it->second.principal, token);
            return it->second.principal;
        }
    }

    std::shared_ptr<share::Principal> principal;
    try {
        principal = manager->resolvePrincipal(
            token,
            session->ipAddress.empty() ? std::nullopt : std::make_optional(session->ipAddress),
            session->userAgent.empty() ? std::nullopt : std::make_optional(session->userAgent));
    } catch (const std::exception& e) {
        throw Forbidden(std::string("Share access denied: ") + e.what());
    }
    if (!principal) throw Forbidden("Share access denied");
    session->setSharePrincipal(principal, token);
    {
        std::scoped_lock lock(cacheMutex());
        pruneLocked(now);
        principals()[key] = CachedPrincipal{principal, now, epoch};
    }
    return principal;
}

// A direct link's share session for one client (link token + address + user agent).
struct DirectSession {
    std::string id;
    std::string token;
    Clock::time_point at;
    std::string client;
    uint64_t epoch{};    // rbac::policyEpoch() it was opened in
};

constexpr std::size_t kMaxDirectSessions = 4096;
// New share sessions per link: each is a database row, and a client picks its own user agent.
constexpr share::RateLimitPolicy kDirectOpens{.max_attempts = 120, .window = std::chrono::seconds(60)};
// Unknown sessions one address may come with: each is written to the audit log.
constexpr share::RateLimitPolicy kUnknownSessions{.max_attempts = 20, .window = std::chrono::seconds(60)};

std::mutex& directMutex() {
    static std::mutex m;
    return m;
}

std::unordered_map<std::string, DirectSession>& directSessions() {
    static std::unordered_map<std::string, DirectSession> map;
    return map;
}

share::RateLimiter& unknownSessions() {
    static share::RateLimiter limiter;
    return limiter;
}

share::RateLimiter& directOpens() {
    static share::RateLimiter limiter;
    return limiter;
}

[[nodiscard]] std::string headerText(const Request& req, const std::string_view name) {
    const auto it = req.find(name);
    return it == req.end() ? std::string{} : std::string(it->value());
}

// Held across the open, so a download manager's parallel first requests share one session (and one download count).
[[nodiscard]] DirectSession directSession(share::Manager& manager, const std::string& publicToken,
                                          const std::string& address, const std::string& userAgent,
                                          const share::LinkKind kind) {
    const auto key = digest(publicToken + '\n' + address + '\n' + userAgent);
    const auto now = Clock::now();
    std::scoped_lock lock(directMutex());
    auto& sessions = directSessions();
    // Sessions can be revoked while their link goes on (a package that is given to another server): not used again then.
    const auto epoch = rbac::policyEpoch();
    if (const auto it = sessions.find(key); it != sessions.end() && it->second.epoch == epoch && now - it->second.at < kAuditWindow)
        return it->second;
    if (!directOpens().check(digest(publicToken), kDirectOpens, now).allowed)
        throw TooManyRequests("This link is being opened too often; try again in a minute");

    if (sessions.size() >= kMaxDirectSessions)
        std::erase_if(sessions, [now](const auto& item) { return now - item.second.at >= kAuditWindow; });
    if (sessions.size() >= kMaxDirectSessions) sessions.clear();

    const auto opened = manager.openPublicSession(
        publicToken, address.empty() ? std::nullopt : std::make_optional(address),
        userAgent.empty() ? std::nullopt : std::make_optional(userAgent), kind);
    if (!opened.ready() || !opened.session) throw LinkUnavailable("link needs a verified email");
    return sessions[key] = DirectSession{opened.session->id, opened.session_token, now, key, epoch};
}

[[nodiscard]] share::Operation shareOperationFor(const Need need) {
    switch (need) {
        case Need::Preview: return share::Operation::Preview;
        case Need::Download: return share::Operation::Download;
        case Need::Overwrite: return share::Operation::Overwrite;
        case Need::List: return share::Operation::List;
    }
    return share::Operation::Preview;
}

void requireUserAction(const std::shared_ptr<rbac::identities::User>& user,
                       const std::shared_ptr<storage::Engine>& engine, const std::filesystem::path& vaultPath,
                       const FsAction action) {
    if (!user) throw Unauthorized("Request requires a user");
    if (!engine || !engine->vault) throw NotFound("Storage engine is unavailable");
    if (!rbac::resolver::Vault::has<FsAction>({
            .user = user,
            .permission = action,
            .vault_id = engine->vault->id,
            .path = engine->vaultPathToFusePath(vaultPath)
        }))
        throw Forbidden("Permission denied");
    // Every HTTP lane that writes asks for Write or Overwrite here, before it stages a byte: a vault held as another
    // server's copy refuses (the server mirror's gate; errorFor answers 503 read_only with the reason).
    if (action == FsAction::Write || action == FsAction::Overwrite)
        vh::mirror::access::requireWritable(engine->vault->id, "an upload");
}

void requireUserNeed(const std::shared_ptr<rbac::identities::User>& user,
                     const std::shared_ptr<storage::Engine>& engine, const std::shared_ptr<fs::model::Entry>& entry,
                     const Need need) {
    switch (need) {
        case Need::Preview:
        case Need::Download:
            requireUserAction(user, engine, entry->path, FsAction::Read);
            if (entry->isDirectory()) requireUserAction(user, engine, entry->path, FsAction::List);
            return;
        case Need::Overwrite:
            requireUserAction(user, engine, entry->path, FsAction::Overwrite);
            return;
        case Need::List:
            requireUserAction(user, engine, entry->path, FsAction::List);
            return;
    }
}

// Nothing the caller may see at `vaultPath`: nothing is there, or an entry it cannot Lookup (hidden equals missing).
// 404 only to a caller who may list the nearest folder it can see, which would show the name absent anyway; 403, the
// answer an existing entry it may not use gets, to anyone else (no existence oracle). The one rule ops::fs answers by
// too (rbac::fs::visibility::mayKnowAbsent).
[[noreturn]] void throwAbsent(const std::shared_ptr<rbac::identities::User>& user,
                              const std::shared_ptr<storage::Engine>& engine, const std::filesystem::path& vaultPath) {
    if (!user) throw Unauthorized("Request requires a user");
    if (!engine || !engine->vault) throw NotFound("Storage engine is unavailable");
    if (rbac::fs::visibility::mayKnowAbsent(user, engine->vault->id, vaultPath)) throw NotFound("Not found");
    throw Forbidden("Permission denied");
}

void requireHumanNeed(const Caller& caller, const std::shared_ptr<storage::Engine>& engine,
                      const std::shared_ptr<fs::model::Entry>& entry, const Need need) {
    if (!caller.session || !caller.session->user) throw Unauthorized("Request requires a user session");
    requireUserNeed(caller.session->user, engine, entry, need);
}

void checkExpect(const std::shared_ptr<fs::model::Entry>& entry, const Expect expect) {
    const bool isFile = static_cast<bool>(std::dynamic_pointer_cast<fs::model::File>(entry));
    // Symlinks (and anything else that is neither a file nor a directory) are never HTTP targets: the handlers
    // dereference the File they are given.
    if (!isFile && !entry->isDirectory()) throw BadRequest("Target is not a regular file or directory");
    if (expect == Expect::File && !isFile) throw BadRequest("Target is not a regular file");
    if (expect == Expect::Directory && !entry->isDirectory()) throw BadRequest("Target is not a directory");
}

[[nodiscard]] Target fromEntry(std::shared_ptr<storage::Engine> engine, std::shared_ptr<fs::model::Entry> entry,
                               const uint32_t vaultId, std::string vaultPath) {
    Target target;
    target.engine = std::move(engine);
    target.file = std::dynamic_pointer_cast<fs::model::File>(entry);
    target.entry = std::move(entry);
    target.vaultId = vaultId;
    target.vaultPath = std::move(vaultPath);
    return target;
}

}

Params parseQuery(const std::string_view target) {
    Params params;
    const auto pos = target.find('?');
    if (pos == std::string_view::npos) return params;
    auto query = target.substr(pos + 1);
    while (!query.empty()) {
        const auto amp = query.find('&');
        const auto pair = query.substr(0, amp);
        if (const auto eq = pair.find('='); eq != std::string_view::npos)
            params[urlDecode(pair.substr(0, eq))] = urlDecode(pair.substr(eq + 1));
        if (amp == std::string_view::npos) break;
        query.remove_prefix(amp + 1);
    }
    return params;
}

bool isShareLane(const Params& params) {
    const auto it = params.find("share");
    return it != params.end() && it->second == "1";
}

namespace {
thread_local const std::shared_ptr<ws::Session>* devicePrincipal = nullptr;
thread_local const std::shared_ptr<ws::Session>* shareVisitor = nullptr;
}

ShareVisitorScope::ShareVisitorScope(std::shared_ptr<ws::Session> visitor)
    : visitor_(std::move(visitor)), previous_(shareVisitor) {
    shareVisitor = &visitor_;
}

ShareVisitorScope::~ShareVisitorScope() { shareVisitor = previous_; }

DevicePrincipalScope::DevicePrincipalScope(std::shared_ptr<ws::Session> principal)
    : principal_(std::move(principal)), previous_(devicePrincipal) {
    devicePrincipal = &principal_;
}

DevicePrincipalScope::~DevicePrincipalScope() { devicePrincipal = previous_; }

const std::shared_ptr<ws::Session>* DevicePrincipalScope::current() noexcept { return devicePrincipal; }

Caller authenticate(const Request& req, const Params& params) {
    Caller caller;
    caller.share = isShareLane(params);
    if (const auto* device = DevicePrincipalScope::current()) {
        // A paired device is its user: the human lanes only, never a share link's.
        if (caller.share) throw Forbidden("share links are not served on the device listener");
        if (!*device || !(*device)->user || (*device)->closing() || !(*device)->user->authorizing())
            throw Unauthorized("Unauthorized: this device session has ended");
        caller.session = *device;
        auth::identity::HttpLane::attach(caller.session);
        return caller;
    }
    if (shareVisitor) {
        if (!caller.share) throw Forbidden("a share link's visitor has nothing but the share lanes");
        caller.session = *shareVisitor;
    } else {
        try {
            caller.session = hooks::sessionResolver()(req);
        } catch (const std::exception& e) {
            throw Unauthorized(std::string("Unauthorized: ") + e.what());
        }
    }
    if (!caller.session) throw Unauthorized("Unauthorized: no session");
    if (caller.share) {
        if (!caller.session->isShareMode() || caller.session->user)
            throw Unauthorized("Unauthorized: requires a ready share session");
    } else if (!caller.session->user) {
        throw Unauthorized("Unauthorized: requires a user session");
    }
    auth::identity::HttpLane::attach(caller.session);
    return caller;
}

std::shared_ptr<const ws::Through> throughOf(const Request& req) {
    if (DevicePrincipalScope::current() || shareVisitor || !isShareLane(parseQuery(std::string_view(req.target().data(), req.target().size()))))
        return nullptr;
    try {
        const auto session = hooks::sessionResolver()(req);
        return session ? session->through() : nullptr;
    } catch (const std::exception&) {
        return nullptr;  // authenticate says why
    }
}

bool isOwnShare(const Request& req) {
    if (DevicePrincipalScope::current() || shareVisitor) return false;
    const std::string_view target(req.target().data(), req.target().size());
    const auto params = parseQuery(target);
    const auto path = target.substr(0, target.find('?'));
    if (path == "/download/link" || path == "/download/package") return !params.contains("via");
    return isShareLane(params);
}

std::string visitorAddress(const Request& req) {
    // This listener sits behind the node's own proxy on loopback, which names the client.
    return ws::cookie_policy::clientAddress("127.0.0.1", headerText(req, "X-Real-IP"), headerText(req, "X-Forwarded-For"));
}

namespace {

// A visitor who comes with nothing but a token in the address: no cookie, no page.
struct Visitor {
    std::shared_ptr<share::Manager> manager;
    std::string address;
    std::string userAgent;
};

[[nodiscard]] Visitor visitorOf(const Request& req) {
    if (DevicePrincipalScope::current()) throw LinkUnavailable("share links are not served on the device listener");
    Visitor visitor{.manager = hooks::shareManager()(),
                    .address = visitorAddress(req),
                    .userAgent = headerText(req, "User-Agent").substr(0, 512)};
    if (!visitor.manager) throw std::runtime_error("Share services are unavailable");
    return visitor;
}

[[nodiscard]] Caller shareCaller(const Visitor& visitor, const std::string& sessionId, const std::string& sessionToken,
                                 std::string client) {
    Caller caller;
    caller.share = true;
    caller.session = std::make_shared<ws::Session>(std::make_shared<ws::Router>());
    caller.session->ipAddress = visitor.address;
    caller.session->userAgent = visitor.userAgent;
    caller.session->setPendingShareSession(sessionId, sessionToken);
    caller.shareClient = std::move(client);
    auth::identity::HttpLane::attach(caller.session);
    return caller;
}

// At a linked server, a link that was given to that one.
template <typename Which>
void requireGivenTo(const Which& link, const std::optional<std::string>& front) {
    try {
        share::packages::requireFront(link, front);
    } catch (const ops::Refused& e) {
        throw LinkUnavailable(e.what());
    }
}

// Checked on every request, before anything is written: a revoked, expired or rotated link stops at once, and a wrong
// token costs no session row and no audit row.
[[nodiscard]] Caller openLink(const Visitor& visitor, const std::string& publicToken, const share::LinkKind kind,
                              const std::optional<std::string>& front = std::nullopt) {
    try {
        const auto link = visitor.manager->resolvePublicLink(publicToken, kind);
        if (!link || (kind == share::LinkKind::Package && link->requiresEmail())) throw LinkUnavailable("not a direct download link");
        if (kind == share::LinkKind::Share) requireGivenTo(*link, front);
        if (kind == share::LinkKind::Share && !link->allowsDirectDownload()) throw OpensOnItsPage("not a direct download link");
        const auto direct = directSession(*visitor.manager, publicToken, visitor.address, visitor.userAgent, kind);
        return shareCaller(visitor, direct.id, direct.token, direct.client);
    } catch (const ops::Denied& e) {
        throw LinkUnavailable(e.what());
    } catch (const std::invalid_argument& e) {
        throw LinkUnavailable(e.what());
    }
}

// The session of somebody who confirmed their address on the link's page. Its id is known once it is looked up.
[[nodiscard]] bool isSessionToken(const std::string& token) { return token.starts_with("vhss_"); }

[[nodiscard]] std::pair<Caller, std::shared_ptr<share::Principal>> confirmedVisitor(const Visitor& visitor, const std::string& sessionToken) {
    if (!unknownSessions().peek(visitor.address, kUnknownSessions).allowed)
        throw TooManyRequests("Too many tries; try again in a minute");
    auto caller = shareCaller(visitor, "unchecked", sessionToken, {});
    try {
        auto principal = sharePrincipal(caller, visitor.manager);
        return {std::move(caller), std::move(principal)};
    } catch (const Forbidden& e) {
        (void)unknownSessions().check(visitor.address, kUnknownSessions);
        throw LinkUnavailable(e.what());
    }
}

}

Caller authenticateDirectLink(const Request& req, const std::string& token, const std::optional<std::string>& front) {
    const auto visitor = visitorOf(req);
    if (!isSessionToken(token)) return openLink(visitor, token, share::LinkKind::Share, front);
    auto [caller, principal] = confirmedVisitor(visitor, token);
    if (principal->grant.target_type == share::TargetType::Package || !principal->email_verified)
        throw LinkUnavailable("not the session of a share link's confirmed visitor");
    requireGivenTo(principal->share_id, front);
    return std::move(caller);
}

Target authenticatePackage(const Request& req, const std::string& token) {
    const auto visitor = visitorOf(req);
    Caller caller;
    std::shared_ptr<share::Principal> principal;
    if (isSessionToken(token)) std::tie(caller, principal) = confirmedVisitor(visitor, token);
    else {
        caller = openLink(visitor, token, share::LinkKind::Package);
        principal = sharePrincipal(caller, visitor.manager);
    }
    if (principal->grant.target_type != share::TargetType::Package) throw LinkUnavailable("not a package");
    const auto& cache = runtime::Deps::get().fsCache;
    auto target = fromEntry(hooks::engineResolver()(principal->vault_id), cache->getEntryById(principal->root_entry_id),
                            principal->vault_id, "/");
    if (!target.engine || !target.entry) throw LinkUnavailable("the package's vault is unavailable");
    target.share = ShareContext{.manager = visitor.manager, .principal = principal, .sharePath = "/",
                                .client = caller.shareClient, .downloadEvent = "package.download"};
    return target;
}

Target resolveUserPath(const std::shared_ptr<rbac::identities::User>& user, const uint32_t vaultId, const std::string& rawPath,
                       const Need need, const Expect expect) {
    if (!share::Scope::contains("/", rawPath)) throw BadRequest("Path escapes the vault");
    const auto vaultPath = share::Scope::normalizeVaultPath(rawPath);

    const auto engine = hooks::engineResolver()(vaultId);
    if (!engine) throw NotFound("Not found");

    const auto entry = engine->vault ? rbac::fs::visibility::visibleEntry(user, engine->vault->id, vaultPath) : nullptr;
    if (!entry) throwAbsent(user, engine, vaultPath);
    requireUserNeed(user, engine, entry, need);
    checkExpect(entry, expect);
    return fromEntry(engine, entry, vaultId, vaultPath);
}

void requireUser(const std::shared_ptr<rbac::identities::User>& user, const std::shared_ptr<storage::Engine>& engine,
                 const std::filesystem::path& vaultPath, const FsAction action) {
    if (!share::Scope::contains("/", vaultPath.string())) throw BadRequest("Path escapes the vault");
    requireUserAction(user, engine, share::Scope::normalizeVaultPath(vaultPath.string()), action);
}

Target resolveCreate(const Caller& caller, const Params& params) {
    if (caller.share) throw Forbidden("Uploading through share links is not supported on this lane");
    const auto& user = caller.session ? caller.session->user : nullptr;
    if (!user) throw Unauthorized("Request requires a user session");

    const auto vaultId = parseVaultId(params);
    const auto rawPath = pathParam(params);
    if (!share::Scope::contains("/", rawPath)) throw BadRequest("Path escapes the vault");
    const auto vaultPath = share::Scope::normalizeVaultPath(rawPath);
    if (vaultPath == "/" || rawPath.ends_with('/')) throw BadRequest("The path must name a file");

    const auto engine = hooks::engineResolver()(vaultId);
    if (!engine) throw NotFound("Not found");
    requireUserAction(user, engine, vaultPath, FsAction::Write);

    const auto& cache = runtime::Deps::get().fsCache;
    auto entry = cache ? cache->getEntry(engine->vaultPathToFusePath(vaultPath)) : nullptr;
    return fromEntry(engine, std::move(entry), vaultId, vaultPath);
}

Target resolvePath(const Caller& caller, const uint32_t vaultId, const std::string& rawPath, const Need need,
                   const Expect expect) {
    if (caller.share) throw BadRequest("Share requests address paths relative to the share");
    return resolveUserPath(caller.session ? caller.session->user : nullptr, vaultId, rawPath, need, expect);
}

Target resolve(const Caller& caller, const Params& params, const Need need, const Expect expect) {
    const auto entryId = entryParam(params);
    if (!caller.share) {
        const auto vaultId = parseVaultId(params);
        if (!entryId) return resolvePath(caller, vaultId, pathParam(params), need, expect);
        // By id: the same resolution as by path (one evaluator). An unknown id, one from another vault, or one the
        // caller cannot see (hidden equals missing), says no more than a missing top-level path would: 404 only to a
        // caller who may list the vault root, 403 otherwise. Asked of a top-level name (the rule reads only what is
        // above it), never of the root itself, which is always there.
        const auto& user = caller.session ? caller.session->user : nullptr;
        if (const auto path = entryVaultPath(*entryId, vaultId);
            path && rbac::fs::visibility::visibleEntry(user, vaultId, *path))
            return resolvePath(caller, vaultId, *path, need, expect);
        const auto engine = hooks::engineResolver()(vaultId);
        if (!engine) throw NotFound("Not found");
        throwAbsent(user, engine, "/entry");
    }
    if (need == Need::Overwrite) throw Forbidden("Editing through share links is not supported");

    const auto manager = hooks::shareManager()();
    const auto resolver = hooks::shareResolver()();
    if (!manager || !resolver) throw std::runtime_error("Share services are unavailable");
    const auto principal = sharePrincipal(caller, manager);
    const auto actor = caller.session->rbacActor();
    // By id, the entry's vault path then goes through the same share scope check as a share-relative path. An id
    // outside the link's root answers exactly like an unknown id (404), so a recipient can't probe which ids exist
    // elsewhere in the vault.
    std::string sharePath;
    auto pathMode = share::TargetPathMode::ShareRelative;
    if (entryId) {
        const auto path = resolver->vaultPathOfEntry(*entryId, principal->vault_id);
        if (!path || !share::Scope::contains(principal->root_path, *path)) throw NotFound("Not found");
        sharePath = *path;
        pathMode = share::TargetPathMode::VaultRelative;
    } else {
        sharePath = pathParam(params);
    }

    share::ResolvedTarget resolved;
    try {
        resolved = resolver->resolve(actor, {
            .path = sharePath,
            .operation = shareOperationFor(need),
            .path_mode = pathMode,
            .expected_target_type = expect == Expect::File ? std::make_optional(share::TargetType::File)
                                    : expect == Expect::Directory ? std::make_optional(share::TargetType::Directory)
                                                                  : std::nullopt
        });
        if (resolved.target_type == share::TargetType::Directory)
            (void)resolver->resolve(actor, {
                .path = sharePath,
                .operation = share::Operation::List,
                .path_mode = pathMode,
                .expected_target_type = share::TargetType::Directory
            });
    } catch (const std::exception& e) {
        const std::string message = e.what();
        if (message.find("not found") != std::string::npos) throw NotFound("Not found");
        throw Forbidden(message);
    }
    if (!resolved.entry) throw NotFound("Not found");

    const auto engine = hooks::engineResolver()(resolved.vault_id);
    if (!engine) throw NotFound("Not found");
    auto target = fromEntry(engine, resolved.entry, resolved.vault_id, resolved.vault_path);
    const auto sharePathResolved = resolved.share_path;
    target.share = ShareContext{.manager = manager,
                                .resolver = resolver,
                                .principal = principal,
                                .resolved = std::make_shared<share::ResolvedTarget>(std::move(resolved)),
                                .sharePath = sharePathResolved,
                                .client = caller.shareClient};
    return target;
}

void requireHumanChild(const Caller& caller, const Target& root, const std::shared_ptr<fs::model::Entry>& child) {
    if (!child) throw NotFound("Archive child is unavailable");
    requireHumanNeed(caller, root.engine, child, Need::Download);
}

namespace {

[[nodiscard]] std::string shareAccessKey(const Target& target, const std::string_view eventType) {
    const auto generation = target.file ? storage::generationOf(*target.file).sourceId() : std::string{"dir"};
    return std::string(eventType) + "|" +
           (target.share->client.empty() ? target.share->principal->share_session_id : target.share->client) + "|" +
           std::to_string(target.entry->id) + "|" + generation;
}

}

std::function<bool()> shareDownloadGuard(const Target& target) {
    if (!target.share || !target.share->principal || !target.share->manager || !target.entry) return {};
    struct State {
        std::optional<uint64_t> epoch{};  // unset: the link is asked about once more as the first byte goes out
        Clock::time_point keepAt{};
        Clock::time_point retryAt{};
    };
    // Everything that ends a link early moves the policy epoch, so the database is asked only then.
    return [manager = target.share->manager, principal = target.share->principal, state = std::make_shared<State>()]() {
        const auto now = Clock::now();
        if (const auto epoch = rbac::policyEpoch(); epoch != state->epoch && now >= state->retryAt) {
            try {
                if (!manager->downloadMayContinue(*principal)) {
                    log::Registry::http()->info("[HttpAccess] A download of share {} ends: its link is no longer open",
                                                principal->share_id);
                    return false;
                }
                state->epoch = epoch;
            } catch (const std::exception& e) {
                // It was allowed when it started, and a database that doesn't answer has not revoked it: ask again soon.
                state->retryAt = now + kGuardRetry;
                log::Registry::http()->warn("[HttpAccess] Could not check a running share download: {}", e.what());
            }
        }
        if (now >= state->keepAt) {
            state->keepAt = now + kKeepSessionEvery;
            try {
                manager->keepDownloadSession(*principal);
            } catch (const std::exception& e) {
                log::Registry::http()->warn("[HttpAccess] Could not keep a share session: {}", e.what());
            }
        }
        return true;
    };
}

bool recordShareAccess(const Target& target, const std::string_view eventType, const bool countsAsDownload,
                       const std::optional<uint64_t> bytes, const std::function<bool()>& goesOn) {
    if (!target.share || !target.share->principal || !target.share->manager || !target.entry) return true;
    const auto& principal = *target.share->principal;
    const auto key = shareAccessKey(target, eventType);

    std::promise<bool> decision;
    std::shared_future<bool> pending;
    // The decision of the last half hour, if there was one. Else `decide` makes this request the one that takes it.
    const auto known = [&](const bool decide) {
        const auto now = Clock::now();
        std::scoped_lock lock(cacheMutex());
        pruneLocked(now);
        auto& shares = shareAccess();
        if (const auto it = shares.find(key); it != shares.end() && now - it->second.at < kAuditWindow) pending = it->second.allowed;
        else if (decide) shares[key] = ShareAccessSlot{now, decision.get_future().share()};
        return pending.valid();
    };
    if (goesOn && !known(false)) {
        try {
            // It leaves no decision behind: a request for something else, such as all of it from the start, takes its own.
            if (goesOn()) return true;
        } catch (const std::exception& e) {
            log::Registry::http()->warn("[HttpAccess] What a share download goes on with is not known (refusing): {}", e.what());
            return false;
        }
    }
    if (pending.valid() || known(true)) {
        // Another request owns this logical download's decision; follow it (fail closed if it never settles).
        return pending.wait_for(std::chrono::seconds(30)) == std::future_status::ready && pending.get();
    }

    bool allowed = true;
    try {
        if (countsAsDownload) allowed = target.share->manager->consumeDownload(principal);
    } catch (const std::exception& e) {
        log::Registry::http()->warn("[HttpAccess] Share download accounting failed (refusing): {}", e.what());
        allowed = false;
    }
    if (allowed) {
        try {
            target.share->manager->appendAccessAuditEvent(principal, {
                .event_type = std::string(eventType),
                .target = {
                    .vault_id = target.vaultId,
                    .target_entry_id = target.entry->id,
                    .target_path = target.vaultPath
                },
                .status = share::AuditStatus::Success,
                .bytes_transferred = bytes,
                .error_code = std::nullopt,
                .error_message = std::nullopt
            });
        } catch (const std::exception& e) {
            log::Registry::http()->warn("[HttpAccess] Share audit write failed: {}", e.what());
        }
    }
    decision.set_value(allowed);
    if (!allowed) {
        std::scoped_lock lock(cacheMutex());
        shareAccess().erase(key);  // a refused download is decided again next time (the limit may have been raised)
    }
    return allowed;
}

void recordHumanAccess(const Caller& caller, const Target& target, const std::string_view eventType) {
    if (!caller.session || !caller.session->user || !target.entry) return;
    const auto generation = target.file ? storage::generationOf(*target.file).sourceId() : std::string{"dir"};
    const auto key = std::string(eventType) + "|u" + std::to_string(caller.session->user->id) + "|" +
                     std::to_string(target.entry->id) + "|" + generation;
    if (!firstInWindow(key)) return;
    log::Registry::audit()->info("[http] {} user={} vault={} {}", eventType, caller.session->user->id,
                                 target.vaultId, log::file(target.entry->id, target.vaultPath));
}

void clearCachesForTesting() {
    std::scoped_lock lock(cacheMutex());
    principals().clear();
    recentAccess().clear();
    shareAccess().clear();
    {
        std::scoped_lock direct(directMutex());
        directSessions().clear();
        directOpens().reset();
    }
    unknownSessions().reset();
}

namespace hooks {

namespace {
std::shared_ptr<ws::Session> defaultSessionResolver(const Request& req) {
    if (isShareLane(parseQuery(std::string_view(req.target().data(), req.target().size())))) {
        const auto token = protocols::extractCookie(req, "share_refresh");
        if (token.empty()) throw std::runtime_error("Share refresh token not set");
        return runtime::Deps::get().sessionManager->validateRawShareRefreshToken(token);
    }
    const auto token = protocols::extractCookie(req, "refresh");
    if (token.empty()) throw std::runtime_error("Refresh token not set");
    return runtime::Deps::get().sessionManager->validateRawRefreshToken(token);
}
}

SessionResolver& sessionResolver() {
    static SessionResolver value = defaultSessionResolver;
    return value;
}

ShareManagerFactory& shareManager() {
    static ShareManagerFactory value = [] { return std::make_shared<share::Manager>(); };
    return value;
}

ShareResolverFactory& shareResolver() {
    static ShareResolverFactory value = [] { return std::make_shared<share::TargetResolver>(); };
    return value;
}

EngineResolver& engineResolver() {
    static EngineResolver value = [](const uint32_t vaultId) {
        return runtime::Deps::get().storageManager->getEngine(vaultId);
    };
    return value;
}

void resetSessionResolver() { sessionResolver() = defaultSessionResolver; }
void resetShareManager() { shareManager() = [] { return std::make_shared<share::Manager>(); }; }
void resetShareResolver() { shareResolver() = [] { return std::make_shared<share::TargetResolver>(); }; }
void resetEngineResolver() {
    engineResolver() = [](const uint32_t vaultId) { return runtime::Deps::get().storageManager->getEngine(vaultId); };
}

}

}
