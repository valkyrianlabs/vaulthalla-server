#include "protocols/ws/handler/share/Packages.hpp"

#include "db/encoding/timestamp.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Directory.hpp"
#include "fs/model/File.hpp"
#include "ops/Error.hpp"
#include "peer/PackageLane.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/RequestErrors.hpp"
#include "db/query/share/Link.hpp"
#include "db/query/share/Package.hpp"
#include "rbac/identities/User.hpp"
#include "runtime/Deps.hpp"
#include "share/Address.hpp"
#include "share/EmailChallenge.hpp"
#include "share/Link.hpp"
#include "share/Manager.hpp"
#include "share/Packages.hpp"
#include "share/Token.hpp"

#include <nlohmann/json.hpp>

#include <ctime>
#include <stdexcept>
#include <utility>
#include <vector>

namespace vh::protocols::ws::handler::share {

namespace packages_handler_detail {

using vh::share::packages::Changes;
using vh::share::packages::PackagePtr;
using vh::share::packages::UserPtr;

[[nodiscard]] const UserPtr& userOf(const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw ops::Denied("Packages are made by people who are signed in");
    return session->user;
}

[[nodiscard]] json timeJson(const std::optional<std::time_t>& value) {
    return value ? json(db::encoding::timestampToString(*value)) : json(nullptr);
}

[[nodiscard]] json itemsJson(const std::vector<vh::share::PackageItem>& items) {
    auto out = json::array();
    for (const auto& item : items)
        out.push_back({{"name", item.name}, {"type", item.directory ? "directory" : "file"}, {"files", item.files},
                       {"size_bytes", item.size_bytes}});
    return out;
}

[[nodiscard]] json linkJson(const std::string& token, const vh::share::packages::Address& address) {
    return {{"origin", address.origin ? json(*address.origin) : json(nullptr)},
            {"url_path", std::string(vh::share::kPackagePath) + token + (address.home.empty() ? "" : "." + address.home)}};
}

[[nodiscard]] json frontJson(const vh::share::packages::Front& front) {
    return {{"node_id", front.node_id}, {"name", front.name}, {"url", front.url ? json(*front.url) : json(nullptr)}};
}

[[nodiscard]] std::string idOf(const json& payload) { return payload.at("id").get<std::string>(); }

[[nodiscard]] std::optional<std::string> text(const json& payload, const char* field) {
    const auto it = payload.find(field);
    if (it == payload.end() || it->is_null()) return std::nullopt;
    return it->get<std::string>();
}

[[nodiscard]] Changes changesFrom(const json& payload) {
    Changes changes{.name = text(payload, "name"), .recipient = text(payload, "recipient"),
                    .sender = text(payload, "sender"), .message = text(payload, "message")};
    if (const auto it = payload.find("until"); it != payload.end())
        changes.until = it->is_null()      ? std::optional<std::time_t>{}
                        : it->is_number()  ? std::make_optional(static_cast<std::time_t>(it->get<int64_t>()))
                                           : std::make_optional(db::encoding::parsePostgresTimestamp(it->get<std::string>()));
    if (const auto it = payload.find("emails"); it != payload.end() && !it->is_null())
        changes.emails = it->get<std::vector<std::string>>();
    if (const auto it = payload.find("picks"); it != payload.end() && !it->is_null()) {
        changes.picks.emplace();
        for (const auto& pick : *it)
            changes.picks->push_back({.entry_id = pick.at("entry_id").get<uint32_t>(), .include = pick.at("include").get<bool>()});
    }
    if (const auto it = payload.find("via"); it != payload.end())
        changes.front = it->is_null() ? std::optional<std::string>{} : std::make_optional(it->get<std::string>());
    if (const auto it = payload.find("draft"); it != payload.end() && !it->is_null()) changes.draft = it->get<bool>();
    if (const auto it = payload.find("notify"); it != payload.end() && !it->is_null()) changes.notify = it->get<bool>();
    return changes;
}

[[nodiscard]] vh::share::transfers::Summary transfersOf(const std::string& id) {
    return vh::share::transfers::Tracker::instance()->summaries({id})[id];
}

[[nodiscard]] json saved(const UserPtr& user, const PackagePtr& package) {
    const auto& id = package->link->id;
    const auto details = vh::share::packages::get(user, id);
    json link;
    if (details.mine && package->published_at) try {
            link = linkJson(vh::share::packages::token(user, id), vh::share::packages::address(*package));
        } catch (const ops::Refused&) {
            // The server that hands it out doesn't at the moment, or its sender may not send through it any more: its `via` and
            // `via_denied` say so.
        }
    return {{"package", Packages::packageJson(details, transfersOf(id))}, {"link", std::move(link)}};
}

}
namespace packages_detail = packages_handler_detail;

json Packages::packageJson(const vh::share::packages::Overview& overview, const vh::share::transfers::Summary& transfers) {
    const auto& package = *overview.package;
    const auto& link = *package.link;
    uint64_t files = 0, bytes = 0;
    for (const auto& item : overview.items) {
        files += item.files;
        bytes += item.size_bytes;
    }
    return {
        {"id", link.id},
        {"vault_id", link.vault_id},
        {"name", link.name.value_or("")},
        {"recipient", package.recipient},
        {"sender", package.sender},
        {"message", overview.mine ? json(package.message) : json(nullptr)},
        {"state", vh::share::to_string(package.state(std::time(nullptr)))},
        {"until", packages_detail::timeJson(link.expires_at)},
        {"emails", package.emails},
        {"via", overview.via ? packages_detail::frontJson(*overview.via) : json(nullptr)},
        {"via_denied", overview.via_denied},
        {"items", overview.mine ? packages_detail::itemsJson(overview.items) : json::array()},
        {"files", files},
        {"size_bytes", bytes},
        {"missing", overview.missing},
        {"changed", overview.changed},
        {"moved", overview.moved},
        {"opens", link.access_count},
        {"downloads", link.download_count},
        {"last_download_at", packages_detail::timeJson(package.last_download_at)},
        {"created_at", packages_detail::timeJson(link.created_at)},
        {"packed_at", packages_detail::timeJson(package.packed_at)},
        {"owner", overview.owner},
        {"mine", overview.mine},
        {"notify", link.notify},
        {"transfers", vh::share::transfers::toJson(transfers)}
    };
}

json Packages::options(const json&, const std::shared_ptr<Session>& session) {
    const auto& user = packages_detail::userOf(session);
    const auto email = vh::share::packages::emailOption();
    auto servers = json::array();
    for (const auto& front : vh::share::packages::fronts()) {
        servers.push_back(packages_detail::frontJson(front));
        servers.back()["share_links"] = front.share_links;
    }
    return {{"email", {{"available", email.available}, {"reason", email.available ? json(nullptr) : json(email.reason)}}},
            {"origin", vh::share::address::own()},
            {"server_vaults", servers.empty() ? json::array() : json(vh::share::packages::vaultsThroughFronts(user))},
            {"servers", std::move(servers)}};
}

json Packages::list(const json&, const std::shared_ptr<Session>& session) {
    auto out = json::array();
    const auto packages = vh::share::packages::list(packages_detail::userOf(session));
    std::vector<std::string> ids;
    for (const auto& overview : packages) ids.push_back(overview.package->link->id);
    auto transfers = vh::share::transfers::Tracker::instance()->summaries(ids);
    for (const auto& overview : packages) out.push_back(packageJson(overview, transfers[overview.package->link->id]));
    return {{"packages", std::move(out)}};
}

json Packages::get(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto details = vh::share::packages::get(packages_detail::userOf(session), packages_detail::idOf(payload));
    auto picks = json::array();
    for (const auto& picked : details.picks)
        picks.push_back({{"entry_id", picked.pick.entry_id}, {"include", picked.pick.include}, {"name", picked.entry->name},
                         {"path", picked.entry->path.string()}, {"type", picked.entry->isDirectory() ? "directory" : "file"},
                         {"files", picked.files}, {"size_bytes", picked.size_bytes}});
    constexpr std::size_t kNamed = 100;
    const auto named = [](std::vector<std::string> paths) {
        if (paths.size() > kNamed) paths.resize(kNamed);
        return paths;
    };
    auto moved = json::array();
    for (const auto& one : details.moved_paths)
        if (moved.size() < kNamed) moved.push_back({{"path", one.path}, {"to", one.to}});
    return {{"package", packageJson(details, packages_detail::transfersOf(details.package->link->id))}, {"picks", std::move(picks)}, {"missing_paths", named(details.missing_paths)},
            {"changed_paths", named(details.changed_paths)}, {"moved_paths", std::move(moved)},
            {"added", details.added_paths.size()}, {"added_paths", named(details.added_paths)}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Packages::create(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto& user = packages_detail::userOf(session);
    return packages_detail::saved(user, vh::share::packages::create(user, payload.at("vault_id").get<uint32_t>(),
                                                                    packages_detail::changesFrom(payload)));
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Packages::update(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto& user = packages_detail::userOf(session);
    return packages_detail::saved(user, vh::share::packages::update(user, packages_detail::idOf(payload),
                                                                    packages_detail::changesFrom(payload)));
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Packages::pause(const json& payload, const std::shared_ptr<Session>& session) try {
    vh::share::packages::setPaused(packages_detail::userOf(session), packages_detail::idOf(payload), true);
    return {{"paused", true}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Packages::resume(const json& payload, const std::shared_ptr<Session>& session) try {
    vh::share::packages::setPaused(packages_detail::userOf(session), packages_detail::idOf(payload), false);
    return {{"paused", false}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Packages::end(const json& payload, const std::shared_ptr<Session>& session) try {
    vh::share::packages::end(packages_detail::userOf(session), packages_detail::idOf(payload));
    return {{"ended", true}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Packages::remove(const json& payload, const std::shared_ptr<Session>& session) try {
    vh::share::packages::remove(packages_detail::userOf(session), packages_detail::idOf(payload));
    return {{"deleted", true}};
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Packages::link(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto& user = packages_detail::userOf(session);
    const auto id = packages_detail::idOf(payload);
    const auto token = vh::share::packages::token(user, id);
    return packages_detail::linkJson(token, vh::share::packages::address(*db::query::share::Package::get(id)));
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json Packages::replaceLink(const json& payload, const std::shared_ptr<Session>& session) try {
    const auto& user = packages_detail::userOf(session);
    const auto id = packages_detail::idOf(payload);
    // Its address first: a link that can't be given out must not replace one that works.
    (void)vh::share::packages::token(user, id);
    const auto address = vh::share::packages::address(*db::query::share::Package::get(id));
    return packages_detail::linkJson(vh::share::packages::replaceToken(user, id), address);
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

// --- The recipient's page -----------------------------------------------------------------------------------------

namespace packages_handler_detail {

[[nodiscard]] PackageVisitor::ManagerFactory& visitorManagerFactory() {
    static PackageVisitor::ManagerFactory factory = [] { return std::make_shared<vh::share::Manager>(); };
    return factory;
}

[[nodiscard]] PackageVisitor::Client clientOf(const std::shared_ptr<Session>& session, const json& payload) {
    if (!session) throw std::runtime_error("A package's page needs a websocket session");
    const auto some = [](const std::string& value) { return value.empty() ? std::nullopt : std::make_optional(value); };
    const auto kind = payload.is_object() ? text(payload, "kind") : std::nullopt;
    if (kind && *kind != peer::package_lane::kShareLink) throw ops::Invalid("kind is not valid");
    return {.address = some(session->recordedClientAddress()), .userAgent = some(session->userAgent), .shareLink = kind.has_value()};
}

[[nodiscard]] vh::share::LinkKind kindOf(const PackageVisitor::Client& client) {
    return client.shareLink ? vh::share::LinkKind::Share : vh::share::LinkKind::Package;
}

// What a share link that is just a download gives, described as a package of one thing: its page at a linked server has nothing
// else to show, and nothing here opens a folder.
[[nodiscard]] json shareLinkJson(const vh::share::Link& link, const std::string& downloadToken) {
    const auto entry = runtime::Deps::get().fsCache->getEntryById(link.root_entry_id);
    if (!entry) vh::share::packages::refuseUnavailable();
    const auto folder = std::dynamic_pointer_cast<vh::fs::model::Directory>(entry);
    const auto files = folder ? static_cast<uint64_t>(folder->file_count) : 1;
    const auto name = link.public_label.value_or(entry->name);
    return {{"name", name}, {"recipient", ""}, {"sender", ""}, {"message", ""},
            {"until", packages_detail::timeJson(link.expires_at)},
            {"items", json::array({{{"name", entry->name}, {"type", folder ? "directory" : "file"}, {"files", files},
                                    {"size_bytes", entry->size_bytes}}})},
            {"files", files}, {"size_bytes", entry->size_bytes},
            {"filename", folder ? entry->name + ".zip" : entry->name},
            {"download_path", std::string(vh::share::kDirectDownloadPath) + downloadToken}};
}

[[nodiscard]] json visitJson(const vh::share::Link& link, const std::string& downloadToken) {
    if (link.target_type != vh::share::TargetType::Package) return shareLinkJson(link, downloadToken);
    return PackageVisitor::packageJson(vh::share::packages::visit(link.id), downloadToken);
}

// The link a page was opened with. Unknown, paused, over, ended, replaced, or sharing is off: one answer.
[[nodiscard]] std::shared_ptr<vh::share::Link> linkOf(vh::share::Manager& manager, const std::string& token,
                                                      const PackageVisitor::Client& client) {
    try {
        auto link = manager.resolvePublicLink(token, kindOf(client));
        vh::share::packages::requireFront(link->id, client.front);
        if (client.shareLink && (link->link_type != vh::share::LinkType::Download ||
                                 (link->allowed_ops & vh::share::bit(vh::share::Operation::Download)) == 0))
            vh::share::packages::refuseUnavailable();
        return link;
    } catch (const ops::Denied&) {
    } catch (const std::invalid_argument&) {
    }
    vh::share::packages::refuseUnavailable();
}

[[nodiscard]] json openPackage(vh::share::Manager& manager, const json& payload, const PackageVisitor::Client& client) {
    const auto token = payload.at("token").get<std::string>();
    const auto link = linkOf(manager, token, client);
    if (!link->requiresEmail()) {
        db::query::share::Link::touchAccess(link->id);
        return {{"status", "ready"}, {"package", visitJson(*link, token)}};
    }
    // Somebody who confirmed their address before, in this browser.
    if (const auto session = text(payload, "session_token"); session && !session->empty()) {
        std::shared_ptr<vh::share::Principal> principal;
        try {
            principal = manager.resolvePrincipal(*session, client.address, client.userAgent);
        } catch (const std::exception&) {
            // Over, or never confirmed: a new code, then.
        }
        if (principal && principal->share_id == link->id) {
            db::query::share::Link::touchAccess(link->id);
            return {{"status", "ready"}, {"package", visitJson(*link, *session)}};
        }
    }
    return {{"status", "email_required"}};
}

[[nodiscard]] json sendPackageCode(vh::share::Manager& manager, const json& payload, const PackageVisitor::Client& client) {
    const auto token = payload.at("token").get<std::string>();
    (void)linkOf(manager, token, client);
    const auto sent = manager.startEmailChallenge({.public_token = token,
                                                   .session_token = std::nullopt,
                                                   .email = payload.at("email").get<std::string>(),
                                                   .ip_address = client.address,
                                                   .user_agent = client.userAgent,
                                                   .kind = kindOf(client)});
    return {{"challenge_id", sent.challenge ? sent.challenge->id : ""}, {"session_token", sent.session_token}};
}

[[noreturn]] void refuseCode() {
    throw ops::Refused("package_code_refused", "That code isn't right, or it is too old. Check it, or ask for a new one.");
}

[[nodiscard]] json confirmPackageCode(vh::share::Manager& manager, const json& payload, const PackageVisitor::Client& client) {
    const auto link = linkOf(manager, payload.at("token").get<std::string>(), client);
    const auto session = payload.at("session_token").get<std::string>();
    try {
        const auto confirmed = manager.confirmEmailChallenge({.challenge_id = payload.at("challenge_id").get<std::string>(),
                                                              .session_id = {},
                                                              .session_token = session,
                                                              .code = payload.at("code").get<std::string>(),
                                                              .kind = kindOf(client)});
        if (!confirmed.verified || confirmed.session->share_id != link->id) throw ops::Denied("another package's code");
    } catch (const ops::Denied&) {
        refuseCode();
    } catch (const ops::Conflict&) {
        refuseCode();  // too old, used up, or tried too often
    } catch (const ops::NotFound&) {
        refuseCode();
    }
    db::query::share::Link::touchAccess(link->id);
    return {{"status", "ready"}, {"package", visitJson(*link, session)}};
}

}

json PackageVisitor::packageJson(const vh::share::packages::Visit& visit, const std::string& downloadToken) {
    const auto& package = *visit.package;
    return {{"name", package.link->name.value_or("")},
            {"recipient", package.recipient},
            {"sender", package.sender},
            {"message", package.message},
            {"until", packages_detail::timeJson(package.link->expires_at)},
            {"items", packages_detail::itemsJson(visit.contents.items())},
            {"files", visit.contents.files()},
            {"size_bytes", visit.contents.bytes()},
            {"filename", visit.contents.filename(package.link->name.value_or(""))},
            {"download_path", std::string(vh::share::kPackageDownloadPath) + downloadToken}};
}

json PackageVisitor::answer(const std::string_view command, const json& payload, const Client& client) try {
    if (!payload.is_object()) throw std::invalid_argument("The payload must be an object");
    const auto manager = packages_detail::visitorManagerFactory()();
    if (!manager) throw std::runtime_error("Share manager is unavailable");
    if (command == "package.public.open") return packages_detail::openPackage(*manager, payload, client);
    if (command == "package.public.code") return packages_detail::sendPackageCode(*manager, payload, client);
    if (command == "package.public.confirm") return packages_detail::confirmPackageCode(*manager, payload, client);
    throw std::logic_error("Not a command of a package's page");
} catch (...) {
    rethrowRequestErrorsAsInvalid();
}

json PackageVisitor::open(const json& payload, const std::shared_ptr<Session>& session) {
    return answer("package.public.open", payload, packages_detail::clientOf(session, payload));
}

json PackageVisitor::sendCode(const json& payload, const std::shared_ptr<Session>& session) {
    return answer("package.public.code", payload, packages_detail::clientOf(session, payload));
}

json PackageVisitor::confirmCode(const json& payload, const std::shared_ptr<Session>& session) {
    return answer("package.public.confirm", payload, packages_detail::clientOf(session, payload));
}

void PackageVisitor::setManagerFactoryForTesting(ManagerFactory factory) {
    packages_detail::visitorManagerFactory() = std::move(factory);
}

void PackageVisitor::resetManagerFactoryForTesting() {
    packages_detail::visitorManagerFactory() = [] { return std::make_shared<vh::share::Manager>(); };
}

}
