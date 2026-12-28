#include "share/Packages.hpp"

#include "auth/identity/Gate.hpp"
#include "config/Config.hpp"
#include "config/Registry.hpp"
#include "db/query/peer/Peer.hpp"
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
#include "peer/Links.hpp"
#include "protocols/device/Endpoints.hpp"
#include "rbac/PolicyEpoch.hpp"
#include "rbac/fs/Visibility.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "share/Address.hpp"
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
#include <chrono>
#include <ctime>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <regex>
#include <unordered_map>
#include <unordered_set>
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

// The same for a list, which the console asks for again and again: a "no" is an answer, not a refusal to write down, and a
// vault that needs an identity check is neither asked for one nor kept open by it. What is done to a package is checked.
[[nodiscard]] bool listsSharing(const UserPtr& user, const EnginePtr& engine) {
    const rbac::resolver::vault::QuietFilesystemDenials quiet;
    const auto root = engine->vaultPathToFusePath("/");
    return std::ranges::any_of(std::array{Action::SharePublic, Action::SharePublicValidated}, [&](const Action action) {
        return rbac::resolver::Vault::grantsBeforeIdentityCheck<Action>(
            {.user = user, .permission = action, .vault_id = engine->vault->id, .path = root});
    });
}

// A vault that needs an identity check asks for it here, once and aloud: the questions a package asks are quiet ones, and to
// them everything in the vault would just be missing.
void requireOpen(const EnginePtr& engine) {
    if (!auth::identity::admit(*engine->vault)) throw ops::Denied("You can't open this vault");
}

// Whether `user` may send files of this vault through a linked server: a right of its own beside the one to share by link,
// because that server gets the files decrypted (design/sharing/linked-delivery.md). No path rule carries it, so it is the
// vault's as a whole, and it takes both halves: one folder and one file answer for all of them.
[[nodiscard]] bool maySendThrough(const UserPtr& user, const EnginePtr& engine, const bool beforeIdentityCheck = false) {
    if (!user) return false;
    const rbac::resolver::vault::QuietFilesystemDenials quiet;
    const auto ask = [&](std::shared_ptr<fs::model::Entry> entry, const char* path) {
        entry->vault_id = static_cast<int32_t>(engine->vault->id);
        entry->path = path;
        entry->fuse_path = engine->vaultPathToFusePath(path);
        const rbac::resolver::vault::Context<Action> asked{
            .user = user, .permission = Action::ShareThroughServer, .vault_id = engine->vault->id, .entry = std::move(entry)};
        return beforeIdentityCheck ? rbac::resolver::Vault::grantsBeforeIdentityCheck<Action>(asked)
                                   : rbac::resolver::Vault::has<Action>(asked);
    };
    return ask(std::make_shared<fs::model::Directory>(), "/") && ask(std::make_shared<fs::model::File>(), "/any");
}

void requireSendThrough(const UserPtr& user, const EnginePtr& engine) {
    requireOpen(engine);
    if (!maySendThrough(user, engine))
        throw ops::Refused(kServerDeniedCode,
                           "You can't send files of this vault through a linked server. That takes a permission of its own, "
                           "\"Send files through a linked server\". Let the link open at this server, or ask an admin.");
}

// The same for a package or a link that is out: what its sender may do now. For a visitor of its link, or to say how it
// stands, which is about rights and not about an identity check.
[[nodiscard]] bool stillGoesThrough(const Link& link, const bool forVisitor) {
    const auto& storage = runtime::Deps::get().storageManager;
    const auto engine = storage ? storage->getEngine(link.vault_id) : nullptr;
    if (!engine || !engine->vault) return false;
    const auth::identity::SurfaceScope surface(auth::identity::Surface::Share);
    return maySendThrough(vh::identities::manager().user(link.created_by), engine, !forVisitor);
}

[[nodiscard]] Address addressAt(const std::optional<std::string>& node, const Link& link) {
    if (!node) return {.origin = address::own(), .home = {}};
    const auto by = front(*node);
    if (!stillGoesThrough(link, false))
        throw ops::Refused(kServerDeniedCode, "Its link through " + by.name + " doesn't work any more: its sender may not send files of "
                                              "this vault through a linked server. Let the link open at this server, or ask an admin.");
    if (!by.url) throw ops::Refused("package_server_unavailable", by.name + " doesn't hand out this server's links at the moment");
    // It opens at the front, which asks the server named here for it: this one.
    return {.origin = by.url, .home = protocols::device::endpoints::nodeId()};
}

// Which server a link is given to now, and whether it may be: a package's own, or a share link's.
[[nodiscard]] bool isAt(const std::string& id, const std::string& front) {
    const auto link = db::query::share::Link::get(id);
    if (!link) return false;
    if (link->target_type != TargetType::Package) return link->front == front && stillGoesThrough(*link, true);
    const auto package = Query::get(id);
    return package && package->front == front && stillGoesThrough(*package->link, true);
}

// What `user` can pack.
[[nodiscard]] PackSource sourceFor(const UserPtr& user, const EnginePtr& engine, const AccessMode mode) {
    requireOpen(engine);
    const auto vaultId = engine->vault->id;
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

// Letting people have the files takes the right to do that when it happens, not only when they were packed.
void requireMaySend(const UserPtr& user, const EnginePtr& engine, const Package& package) {
    const auto& id = package.link->id;
    const auto mode = package.link->access_mode;
    if (package.front) requireSendThrough(user, engine);
    const auto source = sourceFor(user, engine, mode);
    for (const auto& member : Query::members(id))
        if (const auto entry = member.entry_id && !member.directory ? source.entry(*member.entry_id) : nullptr;
            entry && !source.maySend(entry))
            throw ops::Denied("You can't send \"" + member.path + "\" any more: that takes the right to read it and to share it");
}

// What was picked for a package, where it is now. A file that was replaced by a new one of its name is picked as before,
// and what was left out stays left out: the entry itself, and whatever has taken its place.
[[nodiscard]] std::vector<std::pair<PackagePick, EntryPtr>> picksNow(const std::string& id, const PackSource& source,
                                                                     const EnginePtr& engine) {
    const auto& cache = runtime::Deps::get().fsCache;
    const auto saved = Query::picks(id);
    std::unordered_set<uint32_t> known;
    for (const auto& pick : saved)
        if (pick.entry_id) known.insert(*pick.entry_id);
    std::vector<std::pair<PackagePick, EntryPtr>> out;
    for (const auto& pick : saved) {
        const auto entry = pick.entry_id ? source.entry(*pick.entry_id) : nullptr;
        if (entry) out.emplace_back(PackagePick{.entry_id = entry->id, .include = pick.include}, entry);
        if ((entry && pick.include) || pick.path.empty()) continue;
        const auto folder = pick.folder_id ? cache->getEntryById(*pick.folder_id) : nullptr;
        const std::filesystem::path was(pick.path);
        const auto there = cache->getEntry(engine->vaultPathToFusePath(folder ? folder->path / was.filename() : was));
        if (!there || known.contains(there->id)) continue;
        if (const auto now = source.entry(there->id)) {
            known.insert(now->id);
            out.emplace_back(PackagePick{.entry_id = now->id, .include = pick.include}, now);
        }
    }
    return out;
}

// The server that is to hand it out: one that does so now. The one it has already is left alone, so that another change
// doesn't fail because that server is away. It is its sender who picks one, and that takes the right to.
void requireServing(const UserPtr& user, const EnginePtr& engine, const std::string& nodeId) {
    requireSendThrough(user, engine);
    if (std::ranges::none_of(fronts(), [&](const Front& front) { return front.node_id == nodeId; }))
        throw ops::Refused("package_server_unavailable", "That server doesn't hand out links of this one. A super admin can switch "
                                                         "it on, on both servers, under Linked servers.");
}

struct Effect {
    bool lockedOut{false};  // somebody who could open it before may not any more
    bool reaches{false};    // somebody may open it who couldn't before, or for longer
};

Effect apply(Package& package, const Changes& changes, const std::time_t now) {
    auto& link = *package.link;
    if (link.isRevoked()) throw ops::Conflict("This package has ended");
    const auto endedAt = link.expires_at;
    const auto mode = link.access_mode;
    if (changes.name) link.name = plainText(*changes.name, "The name", 160);
    if (!link.name || link.name->empty()) throw ops::Invalid("Give it a name");
    if (changes.recipient) package.recipient = plainText(*changes.recipient, "The recipient", 160);
    if (changes.sender) package.sender = plainText(*changes.sender, "The sender", 160);
    if (changes.message) package.message = plainText(*changes.message, "The message", 2000, true);
    if (changes.notify) link.notify = *changes.notify;
    if (changes.until) {
        if (*changes.until && **changes.until <= now) throw ops::Invalid("Pick a time that is still to come");
        link.expires_at = *changes.until;
    }
    Effect effect;
    if (changes.emails) {
        auto emails = addresses(*changes.emails);
        const auto someMissing = [](const std::vector<std::string>& from, const std::vector<std::string>& in) {
            return std::ranges::any_of(from, [&](const auto& email) { return std::ranges::find(in, email) == in.end(); });
        };
        effect.lockedOut = !emails.empty() && (package.emails.empty() || someMissing(package.emails, emails));
        effect.reaches = !package.emails.empty() && (emails.empty() || someMissing(emails, package.emails));
        package.emails = std::move(emails);
        link.access_mode = package.emails.empty() ? AccessMode::Public : AccessMode::EmailValidated;
    }
    if (changes.front && *changes.front != package.front) {
        // Its link is another one now, and whoever came by the old way starts again on the new one.
        effect.lockedOut |= package.front.has_value();
        effect.reaches = true;
        package.front = *changes.front;
    }
    effect.reaches |= link.access_mode != mode || (endedAt && (!link.expires_at || *link.expires_at > *endedAt));
    // A draft is a link that is switched off, so nothing that checks a link has to know about drafts.
    if (changes.draft && !*changes.draft && !package.published_at) {
        if (link.expires_at && *link.expires_at <= now) throw ops::Invalid("The end you picked for it has passed. Pick a later one.");
        package.published_at = now;
        link.disabled_at.reset();
        effect.reaches = true;
    }
    if (!package.published_at) {
        if (!link.disabled_at) link.disabled_at = now;
        effect.reaches = false;  // nobody can open a draft; sending it is what counts
    }
    return effect;
}

// Changes a package as it is now. Somebody else may have done so since it was read, and the checks were made for that.
PackagePtr save(const std::string& id, const std::function<void(Package&)>& change, const std::vector<PackagePick>* picks = nullptr,
                const std::vector<PackageMember>* members = nullptr) {
    auto saved = Query::update(id, change, picks, members);
    if (!saved) throw ops::NotFound("There is no such package");
    return saved;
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
            if (member.rewritten) out.changed.push_back(member.path);
            if (auto now = file->path.string(); now != member.source) out.moved.push_back({.path = member.path, .to = std::move(now)});
        }
        out.members.push_back({.path = std::move(member.path), .modified = member.modified, .file = std::move(file)});
    }
    return out;
}

// How a package stands: what is at the top of it, and how many files each list of contentsOf() has.
struct Standing {
    std::vector<PackageItem> items{};
    uint64_t missing{}, changed{}, moved{};
};

// The same for a list, which the console asks for again and again. Going through every file takes its time, so the answer is
// kept while nothing it hangs on changed: `mark` stands for the entries, the policy epoch for everybody's rights. Not for
// longer than a few minutes, in case the mark was read a moment before the entry cache knew.
[[nodiscard]] Standing standingOf(const Package& package, const std::string& mark) {
    struct Kept {
        std::string mark;
        uint64_t epoch{};
        std::chrono::steady_clock::time_point at{};
        Standing standing{};
    };
    static std::mutex mutex;
    static std::unordered_map<std::string, Kept> all;
    const auto now = std::chrono::steady_clock::now();
    const auto epoch = rbac::policyEpoch();
    const auto& id = package.link->id;
    {
        std::scoped_lock lock(mutex);
        if (const auto it = all.find(id); it != all.end() && it->second.mark == mark && it->second.epoch == epoch &&
                                          now - it->second.at < std::chrono::minutes(5))
            return it->second.standing;
    }
    const auto contents = contentsOf(package);
    const Standing standing{.items = contents.items(), .missing = contents.missing.size(), .changed = contents.changed.size(), .moved = contents.moved.size()};
    std::scoped_lock lock(mutex);
    if (all.size() >= 4096) all.clear();
    all.insert_or_assign(id, Kept{.mark = mark, .epoch = epoch, .at = now, .standing = standing});
    return standing;
}

// Files that lie in the picked folders now and aren't in the package: what "pack it again" would bring.
[[nodiscard]] std::vector<std::string> addedSince(const std::string& id, const uint32_t vaultId, const std::vector<PickedEntry>& picked,
                                                  const PackSource& source) {
    std::vector<PackagePick> picks;
    for (const auto& pick : picked) picks.push_back(pick.pick);
    std::vector<PackageMember> now;
    try {
        now = pack(picks, vaultId, kMaxPackageMembers, source);
    } catch (const std::exception&) {
        return {};  // it can't be packed again as it is, which packing it again says best
    }
    std::unordered_set<uint32_t> packed;
    for (const auto& member : Query::members(id))
        if (member.entry_id) packed.insert(*member.entry_id);
    std::vector<std::string> out;
    for (auto& member : now)
        if (!member.directory && !packed.contains(*member.entry_id)) out.push_back(std::move(member.path));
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
    if (changes.front && *changes.front) packages_detail::requireServing(user, engine, **changes.front);
    (void)packages_detail::apply(package, changes, std::time(nullptr));
    packages_detail::requireAllowed(link.access_mode, engine);
    const auto members = pack(*changes.picks, vaultId, kMaxPackageMembers,
                              packages_detail::sourceFor(user, engine, link.access_mode));
    auto created = Query::create(package, *changes.picks, members);
    packages_detail::audit("package.create", user, *created->link);
    return created;
}

PackagePtr update(const UserPtr& user, const std::string& id, const Changes& changes) {
    auto package = packages_detail::requirePackage(user, id);
    auto& link = *package->link;
    if (changes.name || changes.recipient || changes.sender || changes.message || changes.emails || changes.picks || changes.front ||
        changes.draft || changes.notify)
        packages_detail::requireSender(user, *package);
    const auto engine = packages_detail::engineOf(link.vault_id);
    const bool mine = link.created_by == user->id;
    if (mine) packages_detail::requireOpen(engine);  // its sender is shown what is in it afterwards
    const auto now = std::time(nullptr);
    if (changes.front && *changes.front && *changes.front != package->front) packages_detail::requireServing(user, engine, **changes.front);
    const auto planned = packages_detail::apply(*package, changes, now);
    const auto mode = link.access_mode;
    packages_detail::requireAllowed(mode, engine);

    std::vector<PackageMember> members;
    if (changes.picks && package->front) packages_detail::requireSendThrough(user, engine);
    if (changes.picks)
        members = pack(*changes.picks, link.vault_id, kMaxPackageMembers, packages_detail::sourceFor(user, engine, mode));
    else if (planned.reaches && mine)
        packages_detail::requireMaySend(user, engine, *package);  // anybody else here manages sharing in the vault

    // Packing a big folder takes its time, and somebody may have paused it meanwhile.
    packages_detail::Effect effect;
    auto saved = packages_detail::save(id, [&](Package& current) {
        effect = packages_detail::apply(current, changes, now);
        if (current.link->access_mode != mode || (effect.reaches && !planned.reaches && !changes.picks))
            throw ops::Conflict("It was changed somewhere else at the same time. Look at it again.");
        current.link->updated_by = user->id;
        if (changes.picks) current.packed_by = user->id;
    }, changes.picks ? &*changes.picks : nullptr, changes.picks ? &members : nullptr);
    if (effect.lockedOut) db::query::share::Session::revokeForShare(id);
    rbac::bumpPolicyEpoch();
    packages_detail::audit("package.update", user, link);
    return saved;
}

std::vector<Overview> list(const UserPtr& user) {
    packages_detail::requireUser(user);
    std::vector<uint32_t> managed;
    for (const auto& engine : runtime::Deps::get().storageManager->getEngines())
        if (engine && engine->vault && packages_detail::listsSharing(user, engine)) managed.push_back(engine->vault->id);
    std::vector<Overview> out;
    const auto now = std::time(nullptr);
    std::map<std::string, Front> servers;
    for (auto& found : Query::list(user->id, managed)) {
        const bool mine = found.package->link->created_by == user->id;
        std::optional<Front> via;
        if (const auto& node = found.package->front) {
            auto known = servers.find(*node);
            if (known == servers.end()) known = servers.emplace(*node, front(*node)).first;
            via = known->second;
        }
        Overview one{.package = std::move(found.package), .items = std::move(found.items), .owner = std::move(found.owner),
                     .via = std::move(via), .mine = mine};
        if (one.package->state(now) != PackageState::Ended) {  // what has ended isn't sent any more, whole or not
            auto standing = packages_detail::standingOf(*one.package, found.mark);
            one.items = std::move(standing.items);
            one.missing = standing.missing;
            if (mine) one.changed = standing.changed, one.moved = standing.moved;
            one.via_denied = one.via && !packages_detail::stillGoesThrough(*one.package->link, false);
        }
        out.push_back(std::move(one));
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
    const auto engine = packages_detail::engineOf(link.vault_id);
    const auto source = out.mine ? std::make_optional(packages_detail::sourceFor(user, engine, link.access_mode)) : std::nullopt;
    if (out.package->front) {
        out.via = front(*out.package->front);
        out.via_denied = out.package->state(std::time(nullptr)) != PackageState::Ended && !packages_detail::stillGoesThrough(*out.package->link, false);
    }
    auto contents = packages_detail::contentsOf(*out.package);
    out.items = contents.items();
    out.missing = contents.missing.size();
    if (!out.mine) return out;
    out.changed = contents.changed.size();
    out.moved = contents.moved.size();
    out.missing_paths = std::move(contents.missing);
    out.changed_paths = std::move(contents.changed);
    out.moved_paths = std::move(contents.moved);
    for (const auto& [pick, entry] : packages_detail::picksNow(id, *source, engine)) {
        PickedEntry picked{.pick = pick, .entry = entry, .size_bytes = entry->size_bytes, .files = 1};
        if (const auto dir = std::dynamic_pointer_cast<fs::model::Directory>(entry)) {
            const auto totals = rbac::fs::visibility::visibleTotals(user, entry);
            picked.size_bytes = totals ? totals->size_bytes : dir->size_bytes;
            picked.files = totals ? totals->file_count : dir->file_count;
        }
        out.picks.push_back(std::move(picked));
    }
    out.added_paths = packages_detail::addedSince(id, link.vault_id, out.picks, *source);
    return out;
}

void setPaused(const UserPtr& user, const std::string& id, const bool paused) {
    const auto package = packages_detail::requirePackage(user, id);
    const auto& link = *package->link;
    // Pausing is for whoever manages sharing too. Letting the files out again is up to whoever sends them.
    if (!paused) packages_detail::requireSender(user, *package);
    if (link.isRevoked()) throw ops::Conflict("This package has ended");
    if (!package->published_at) throw ops::Conflict("This package hasn't been sent yet");
    if (link.isDisabled() == paused) return;
    if (!paused) {
        const auto engine = packages_detail::engineOf(link.vault_id);
        packages_detail::requireAllowed(link.access_mode, engine);
        packages_detail::requireMaySend(user, engine, *package);
    }
    packages_detail::save(id, [&](Package& current) {
        if (current.link->isRevoked()) throw ops::Conflict("This package has ended");
        current.link->disabled_at = paused ? std::make_optional(std::time(nullptr)) : std::nullopt;
        current.link->updated_by = user->id;
    });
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

Address address(const Package& package) { return packages_detail::addressAt(package.front, *package.link); }
Address address(const Link& link) { return packages_detail::addressAt(link.front, link); }

void requireMayGive(const UserPtr& user, const uint32_t vaultId, const std::string& nodeId) {
    packages_detail::requireUser(user);
    packages_detail::requireServing(user, packages_detail::engineOf(vaultId), nodeId);
    for (const auto& front : fronts())
        if (front.node_id == nodeId && !front.share_links)
            throw ops::Refused("package_server_unavailable", front.name + " can only hand out gifts: update Vaulthalla there for share links.");
}

bool mayStillGoThrough(const Link& link) { return packages_detail::stillGoesThrough(link, false); }

void requireFront(const Link& link, const std::optional<std::string>& front) {
    if (front && (link.front != front || !packages_detail::stillGoesThrough(link, true))) refuseUnavailable();
}

std::vector<Front> fronts() {
    const auto links = vh::peer::linkService();
    const auto handsOutLinks = [&](const uint32_t peer) {
        if (!links) return true;
        const auto health = links->health(peer);
        return !health.connected || std::ranges::find(health.features, vh::peer::kFeatureShareLinks) != health.features.end();
    };
    std::vector<Front> out;
    for (const auto& row : db::query::peer::Peers::listLive())
        if (!row.api_only && row.packages.usable())
            out.push_back({.node_id = row.node_id, .name = row.name, .url = row.packages.offer_url, .share_links = handsOutLinks(row.id)});
    return out;
}

Front front(const std::string& nodeId) {
    const auto row = db::query::peer::Peers::latestByNodeId(nodeId);
    if (!row) return {.node_id = nodeId, .name = nodeId, .url = {}};
    const bool now = !row->revoked() && !row->api_only && row->packages.usable();
    return {.node_id = nodeId, .name = row->name, .url = now ? row->packages.offer_url : std::nullopt};
}

void requireFront(const std::string& id, const std::optional<std::string>& front) {
    if (!front) return;
    if (!packages_detail::isAt(id, *front)) refuseUnavailable();
}

std::vector<uint32_t> vaultsThroughFronts(const UserPtr& user) {
    packages_detail::requireUser(user);
    std::vector<uint32_t> out;
    for (const auto& engine : runtime::Deps::get().storageManager->getEngines())
        if (engine && engine->vault && packages_detail::maySendThrough(user, engine, true))
            out.push_back(engine->vault->id);
    std::ranges::sort(out);
    return out;
}

std::function<bool()> frontGuard(const std::string& id, const std::string& front) {
    using Clock = std::chrono::steady_clock;
    struct State {
        uint64_t epoch{};
        Clock::time_point askAgain{};
    };
    // A change of a role, a group or the package moves the policy epoch and is seen at once. An account that is switched off or
    // gets another admin role doesn't, so it is asked now and then as well.
    return [id, front, state = std::make_shared<State>()] {
        constexpr std::chrono::seconds kEvery{2};
        const auto now = Clock::now();
        const auto epoch = rbac::policyEpoch();
        if (epoch == state->epoch && now < state->askAgain) return true;
        *state = {.epoch = epoch, .askAgain = now + kEvery};
        try {
            if (!packages_detail::isAt(id, front)) return false;
        } catch (const std::exception& e) {
            // It was allowed when it started, and a database that doesn't answer has not taken that back.
            log::Registry::http()->warn("[share::packages] Could not check a running download through a linked server: {}", e.what());
        }
        return true;
    };
}

std::string replaceToken(const UserPtr& user, const std::string& id) {
    const auto package = packages_detail::requirePackage(user, id);
    packages_detail::requireSender(user, *package);
    if (package->link->isRevoked()) throw ops::Conflict("This package has ended");
    if (package->published_at)
        packages_detail::requireMaySend(user, packages_detail::engineOf(package->link->vault_id), *package);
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
