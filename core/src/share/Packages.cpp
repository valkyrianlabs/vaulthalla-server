#include "share/Packages.hpp"

#include "auth/identity/Gate.hpp"
#include "config/Config.hpp"
#include "config/Registry.hpp"
#include "db/query/share/AuditEvent.hpp"
#include "db/query/share/Link.hpp"
#include "db/query/share/Package.hpp"
#include "db/query/share/Session.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Directory.hpp"
#include "fs/model/File.hpp"
#include "identities/Manager.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "ops/Error.hpp"
#include "rbac/PolicyEpoch.hpp"
#include "rbac/fs/Visibility.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "share/AuditEvent.hpp"
#include "share/CodeDelivery.hpp"
#include "share/EmailChallenge.hpp"
#include "share/Policy.hpp"
#include "share/Token.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/model/Vault.hpp"

#include <algorithm>
#include <cctype>
#include <ctime>
#include <regex>
#include <utility>

namespace vh::share::packages {

namespace packages_detail {

using Action = rbac::permission::vault::FilesystemAction;
using Query = db::query::share::Package;
using EntryPtr = std::shared_ptr<fs::model::Entry>;
using EnginePtr = std::shared_ptr<storage::Engine>;

[[nodiscard]] EnginePtr engineOf(const uint32_t vaultId) {
    const auto& storage = runtime::Deps::get().storageManager;
    auto engine = storage ? storage->getEngine(vaultId) : nullptr;
    if (!engine || !engine->vault) throw ops::NotFound("There is no such vault");
    return engine;
}

[[nodiscard]] bool may(const UserPtr& user, const Action action, const EntryPtr& entry) {
    return rbac::resolver::Vault::has<Action>({.user = user, .permission = action, .entry = entry});
}

[[nodiscard]] Action sharing(const AccessMode mode) {
    return mode == AccessMode::EmailValidated ? Action::SharePublicValidated : Action::SharePublic;
}

[[nodiscard]] bool managesSharing(const UserPtr& user, const EnginePtr& engine) {
    const auto root = engine->vaultPathToFusePath("/");
    return std::ranges::any_of(std::array{Action::SharePublic, Action::SharePublicValidated}, [&](const Action action) {
        return rbac::resolver::Vault::has<Action>(
            {.user = user, .permission = action, .vault_id = engine->vault->id, .path = root});
    });
}

[[nodiscard]] PackSource sourceFor(const UserPtr& user, const uint32_t vaultId, const AccessMode mode) {
    const auto& cache = runtime::Deps::get().fsCache;
    return {
        .entry = [user, vaultId, cache](const uint32_t id) -> EntryPtr {
            auto entry = cache->getEntryById(id);
            const bool here = entry && entry->vault_id && static_cast<uint32_t>(*entry->vault_id) == vaultId;
            return here && rbac::fs::visibility::canLookup(user, entry) ? entry : nullptr;
        },
        .children = [user, cache](const EntryPtr& dir) {
            return rbac::fs::visibility::visibleChildren(user, dir, cache->listDir(dir->id, false));
        },
        .maySend = [user, mode](const EntryPtr& entry) {
            return may(user, Action::Read, entry) && may(user, sharing(mode), entry) &&
                   (!entry->isDirectory() || may(user, Action::List, entry));
        }
    };
}

void requireUser(const UserPtr& user) {
    if (!user || user->id == 0) throw ops::Denied("Packages are made by people who are signed in");
}

[[nodiscard]] PackagePtr requirePackage(const UserPtr& user, const std::string& id) {
    requireUser(user);
    static const std::regex uuid("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$");
    auto package = std::regex_match(id, uuid) ? Query::get(id) : nullptr;
    if (!package || (package->link->created_by != user->id && !managesSharing(user, engineOf(package->link->vault_id))))
        throw ops::NotFound("There is no such package");
    return package;
}

// Its sender's to do. Whoever manages sharing in the vault keeps it in bounds (its end, a pause); its link would hand them
// files they may not be allowed to read, and its contents and words are somebody else's.
void requireSender(const UserPtr& user, const Package& package) {
    if (package.link->created_by != user->id) throw ops::Denied("Only its sender can do that");
}

[[nodiscard]] std::string trimmed(const std::string& text) {
    const auto first = text.find_first_not_of(" \t\r\n");
    return first == std::string::npos ? std::string{} : text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1);
}

// `text` trimmed, at most `max` characters long (not bytes), without control characters except a message's line breaks.
[[nodiscard]] std::string plainText(const std::string& text, const char* what, const std::size_t max, const bool lines = false) {
    auto out = trimmed(text);
    const auto characters = std::ranges::count_if(out, [](const char c) { return (static_cast<unsigned char>(c) & 0xC0u) != 0x80u; });
    if (static_cast<std::size_t>(characters) > max)
        throw ops::Invalid(std::string(what) + " can be at most " + std::to_string(max) + " characters long");
    if (std::ranges::any_of(out, [lines](const char c) {
            return static_cast<unsigned char>(c) < 0x20 && !(lines && (c == '\n' || c == '\r' || c == '\t'));
        }))
        throw ops::Invalid(std::string(what) + " holds characters that can't be shown");
    return out;
}

[[nodiscard]] std::vector<std::string> addresses(const std::vector<std::string>& emails) {
    std::vector<std::string> out;
    for (const auto& email : emails) {
        const auto address = EmailChallenge::normalizeEmail(email);
        const auto at = address.find('@');
        if (at == 0 || at + 1 == address.size() || address.size() > 254 || address.find('@', at + 1) != std::string::npos ||
            std::ranges::any_of(address, [](const char c) { return static_cast<unsigned char>(c) <= 0x20 || c == ',' || c == ';'; }))
            throw ops::Invalid("\"" + trimmed(email) + "\" is not an email address");
        if (std::ranges::find(out, address) == out.end()) out.push_back(address);
    }
    if (out.size() > kMaxPackageEmails)
        throw ops::Invalid("A package can be for at most " + std::to_string(kMaxPackageEmails) + " addresses");
    return out;
}

void audit(const char* event, const UserPtr& user, const Link& link) {
    auto entry = std::make_shared<AuditEvent>();
    entry->event_type = event;
    entry->actor_type = AuditActorType::OwnerUser;
    entry->actor_user_id = user->id;
    entry->share_id = link.id;
    entry->vault_id = link.vault_id;
    db::query::share::AuditEvent::append(entry);
}

// The rules of the house: sharing switched on for this kind of package, email to send its codes with, and a vault that may
// be shared from.
void requireAllowed(const AccessMode mode, const EnginePtr& engine) {
    policy::requireEnabled(mode);
    if (mode == AccessMode::EmailValidated && !emailOption().available)
        throw ops::Refused(kShareEmailUnavailableCode, "This server isn't set up to send email yet, so it can't confirm addresses");
    const auth::identity::SurfaceScope surface(auth::identity::Surface::Share);
    if (!auth::identity::admit(*engine->vault))
        throw ops::Refused("identity_check_shares_not_allowed",
                           "This vault needs an identity check and doesn't allow sharing (vault.identity.set allow_shares)");
}

// Applies `changes`, and returns whether somebody who could open the package before may not any more.
[[nodiscard]] bool apply(Package& package, const Changes& changes, const std::time_t now) {
    auto& link = *package.link;
    if (changes.name) link.name = plainText(*changes.name, "The name", 160);
    if (!link.name || link.name->empty()) throw ops::Invalid("Give it a name");
    if (changes.recipient) package.recipient = plainText(*changes.recipient, "The recipient", 160);
    if (changes.sender) package.sender = plainText(*changes.sender, "The sender", 160);
    if (changes.message) package.message = plainText(*changes.message, "The message", 2000, true);
    if (changes.until) {
        if (*changes.until && **changes.until <= now) throw ops::Invalid("Pick a time that is still to come");
        link.expires_at = *changes.until;
    }
    bool lockedOut = false;
    if (changes.emails) {
        auto emails = addresses(*changes.emails);
        lockedOut = !emails.empty() && (package.emails.empty() || std::ranges::any_of(package.emails, [&](const auto& email) {
            return std::ranges::find(emails, email) == emails.end();
        }));
        package.emails = std::move(emails);
        link.access_mode = package.emails.empty() ? AccessMode::Public : AccessMode::EmailValidated;
    }
    // A draft is a link that is switched off, so nothing that checks a link has to know about drafts.
    if (changes.draft && !*changes.draft && !package.published_at) {
        package.published_at = now;
        link.disabled_at.reset();
    }
    if (!package.published_at && !link.disabled_at) link.disabled_at = now;
    return lockedOut;
}

[[nodiscard]] bool mayRead(const UserPtr& user, const EntryPtr& entry) {
    try {
        return may(user, Action::Lookup, entry) && may(user, Action::Read, entry);
    } catch (const std::exception& e) {
        log::Registry::auth()->warn("[share::packages] Could not decide whether user {} may read {}: {}", user->id,
                                    log::file(entry->id, entry->fuse_path), e.what());
        return false;
    }
}

[[nodiscard]] PackageContents contentsOf(const Package& package) {
    const auto user = package.packed_by ? vh::identities::manager().user(*package.packed_by) : nullptr;
    const auto& cache = runtime::Deps::get().fsCache;
    // Asked for the package's visitor, whoever made the request: a protected vault answers as the share surface.
    const auth::identity::SurfaceScope surface(auth::identity::Surface::Share);
    const rbac::resolver::vault::QuietFilesystemDenials quiet;
    PackageContents out;
    auto members = Query::members(package.link->id);
    out.members.reserve(members.size());
    for (auto& member : members) {
        std::shared_ptr<fs::model::File> file;
        if (!member.directory) {
            if (member.entry_id && user) file = std::dynamic_pointer_cast<fs::model::File>(cache->getEntryById(*member.entry_id));
            if (!file || !file->vault_id || static_cast<uint32_t>(*file->vault_id) != package.link->vault_id || !mayRead(user, file)) {
                out.missing.push_back(std::move(member.path));
                continue;
            }
        }
        out.members.push_back({.path = std::move(member.path), .modified = member.modified, .file = std::move(file)});
    }
    return out;
}

}

using packages_detail::Query;

PackagePtr create(const UserPtr& user, const uint32_t vaultId, const Changes& changes) {
    packages_detail::requireUser(user);
    const auto engine = packages_detail::engineOf(vaultId);
    const auto root = runtime::Deps::get().fsCache->getEntry(engine->vaultPathToFusePath("/"));
    if (!root) throw ops::NotFound("There is no such vault");
    if (!changes.picks) throw ops::Invalid("Pick at least one file or folder");

    Package package;
    const auto token = Token::forPackage();
    package.link = std::make_shared<Link>();
    auto& link = *package.link;
    link.token_lookup_id = token.lookup_id;
    link.token_hash = token.hash;
    link.created_by = user->id;
    link.vault_id = vaultId;
    link.root_entry_id = root->id;
    link.target_type = TargetType::Package;
    package.packed_by = user->id;
    (void)packages_detail::apply(package, changes, std::time(nullptr));
    packages_detail::requireAllowed(link.access_mode, engine);
    const auto members = pack(*changes.picks, vaultId, kMaxPackageMembers,
                              packages_detail::sourceFor(user, vaultId, link.access_mode));
    auto created = Query::create(package, *changes.picks, members);
    packages_detail::audit("package.create", user, *created->link);
    return created;
}

PackagePtr update(const UserPtr& user, const std::string& id, const Changes& changes) {
    auto package = packages_detail::requirePackage(user, id);
    auto& link = *package->link;
    if (changes.name || changes.recipient || changes.sender || changes.message || changes.emails || changes.picks || changes.draft)
        packages_detail::requireSender(user, *package);
    if (link.isRevoked()) throw ops::Conflict("This package has ended");
    const auto engine = packages_detail::engineOf(link.vault_id);
    const auto before = link.access_mode;
    const bool lockedOut = packages_detail::apply(*package, changes, std::time(nullptr));
    packages_detail::requireAllowed(link.access_mode, engine);
    link.updated_by = user->id;

    const auto source = packages_detail::sourceFor(user, link.vault_id, link.access_mode);
    std::vector<PackageMember> members;
    if (changes.picks) {
        members = pack(*changes.picks, link.vault_id, kMaxPackageMembers, source);
        package->packed_by = user->id;
    } else if (before != link.access_mode) {
        // Handing the same files to other people takes the right to do that.
        for (const auto& member : Query::members(id))
            if (const auto entry = member.entry_id ? source.entry(*member.entry_id) : nullptr; entry && !source.maySend(entry))
                throw ops::Denied("You can't send \"" + member.path + "\" this way");
    }
    auto saved = Query::update(*package, changes.picks ? &*changes.picks : nullptr, changes.picks ? &members : nullptr);
    if (lockedOut) db::query::share::Session::revokeForShare(id);
    rbac::bumpPolicyEpoch();
    packages_detail::audit("package.update", user, link);
    return saved;
}

std::vector<Overview> list(const UserPtr& user) {
    packages_detail::requireUser(user);
    std::vector<uint32_t> managed;
    for (const auto& engine : runtime::Deps::get().storageManager->getEngines())
        if (engine && engine->vault && packages_detail::managesSharing(user, engine)) managed.push_back(engine->vault->id);
    std::vector<Overview> out;
    for (auto& found : Query::list(user->id, managed)) {
        const bool mine = found.package->link->created_by == user->id;
        out.push_back({.package = std::move(found.package), .items = std::move(found.items), .missing = found.missing,
                       .owner = std::move(found.owner), .mine = mine});
    }
    return out;
}

Details get(const UserPtr& user, const std::string& id) {
    Details out;
    out.package = packages_detail::requirePackage(user, id);
    const auto& link = *out.package->link;
    const auto owner = vh::identities::manager().user(link.created_by);
    out.owner = owner ? owner->name() : std::string{};
    out.mine = link.created_by == user->id;
    auto contents = packages_detail::contentsOf(*out.package);
    out.items = contents.items();
    out.missing = contents.missing.size();
    if (!out.mine) return out;
    out.missing_paths = std::move(contents.missing);
    const auto source = packages_detail::sourceFor(user, link.vault_id, link.access_mode);
    for (const auto& pick : Query::picks(id)) {
        const auto entry = source.entry(pick.entry_id);
        if (!entry) continue;
        PickedEntry picked{.pick = pick, .entry = entry, .size_bytes = entry->size_bytes, .files = 1};
        if (const auto dir = std::dynamic_pointer_cast<fs::model::Directory>(entry)) {
            const auto totals = rbac::fs::visibility::visibleTotals(user, entry);
            picked.size_bytes = totals ? totals->size_bytes : dir->size_bytes;
            picked.files = totals ? totals->file_count : dir->file_count;
        }
        out.picks.push_back(std::move(picked));
    }
    return out;
}

void setPaused(const UserPtr& user, const std::string& id, const bool paused) {
    auto package = packages_detail::requirePackage(user, id);
    auto& link = *package->link;
    if (link.isRevoked()) throw ops::Conflict("This package has ended");
    if (!package->published_at) throw ops::Conflict("This package hasn't been sent yet");
    if (link.isDisabled() == paused) return;
    if (!paused) packages_detail::requireAllowed(link.access_mode, packages_detail::engineOf(link.vault_id));
    link.disabled_at = paused ? std::make_optional(std::time(nullptr)) : std::nullopt;
    link.updated_by = user->id;
    (void)Query::update(*package, nullptr, nullptr);
    rbac::bumpPolicyEpoch();
    packages_detail::audit(paused ? "package.pause" : "package.resume", user, link);
}

void end(const UserPtr& user, const std::string& id) {
    const auto package = packages_detail::requirePackage(user, id);
    if (package->link->isRevoked()) return;
    db::query::share::Link::revoke(id, user->id);
    db::query::share::Session::revokeForShare(id);
    rbac::bumpPolicyEpoch();
    packages_detail::audit("package.end", user, *package->link);
}

void remove(const UserPtr& user, const std::string& id) {
    const auto package = packages_detail::requirePackage(user, id);
    packages_detail::audit("package.delete", user, *package->link);
    Query::remove(id);
    rbac::bumpPolicyEpoch();
}

std::string token(const UserPtr& user, const std::string& id) {
    const auto package = packages_detail::requirePackage(user, id);
    packages_detail::requireSender(user, *package);
    return Token::forPackage(package->link->token_lookup_id).raw;
}

std::string replaceToken(const UserPtr& user, const std::string& id) {
    const auto package = packages_detail::requirePackage(user, id);
    packages_detail::requireSender(user, *package);
    if (package->link->isRevoked()) throw ops::Conflict("This package has ended");
    const auto token = Token::forPackage();
    db::query::share::Link::rotateToken(id, token.lookup_id, token.hash, user->id);
    db::query::share::Session::revokeForShare(id);
    rbac::bumpPolicyEpoch();
    packages_detail::audit("package.replace_link", user, *package->link);
    return token.raw;
}

EmailOption emailOption() {
    if (policy::refusal(config::Registry::get().sharing, AccessMode::EmailValidated)) return {.reason = "disabled"};
    if (!makeEmailChallengeCodeSender()->available()) return {.reason = "not_configured"};
    return {.available = true};
}

Visit visit(const std::string& id) {
    Visit out{.package = Query::get(id)};
    if (!out.package) refuseUnavailable();
    out.contents = packages_detail::contentsOf(*out.package);
    // Nothing left to send: said, not sent as an empty archive that looks like a download that worked.
    if (out.contents.files() == 0) refuseUnavailable();
    return out;
}

void refuseUnavailable() {
    throw ops::Refused(kUnavailableCode, "This link isn't available. It may be over; ask whoever sent it to you.");
}

}
