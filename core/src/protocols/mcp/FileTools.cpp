#include "protocols/mcp/FileTools.hpp"

#include "auth/stepup/StepUp.hpp"
#include "config/Registry.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "log/AuditOrigin.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "ops/Error.hpp"
#include "ops/Fs.hpp"
#include "ops/OpaqueVaults.hpp"
#include "ops/Vaults.hpp"
#include "protocols/shell/types.hpp"
#include "rbac/fs/Subtree.hpp"
#include "rbac/fs/Visibility.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/model/Vault.hpp"
#include "vault/opaque/Gate.hpp"

#include "mcp/fs/Tools.hpp"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace vh::protocols::mcp::files {

// Named, not anonymous: the unity build joins this file with others that have helpers of the same names.
namespace file_tools_detail {

namespace tool = vh::mcp::fs;
using tool::At;
using tool::Outcome;
using tool::Refusal;
using FsAction = vh::rbac::permission::vault::FilesystemAction;
using EntryPtr = std::shared_ptr<vh::fs::model::Entry>;
using EnginePtr = std::shared_ptr<vh::storage::Engine>;
namespace visibility = vh::rbac::fs::visibility;

Outcome refused(const Refusal refusal, const At at = At::Path) {
    Outcome out;
    out.refusal = refusal;
    out.at = at;
    return out;
}

struct Vault {
    uint32_t id{};
    EnginePtr engine;
};

bool sameName(const std::string_view a, const std::string_view b) {
    return std::ranges::equal(a, b, [](const char x, const char y) {
        const auto lower = [](const char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
        return lower(x) == lower(y);
    });
}

// The vault the agent named, among the ones the account reaches: by id first, then by name (ASCII case aside).
std::variant<Vault, Outcome> vaultFor(const UserPtr& user, const tool::Request& request) {
    const auto reachable = ops::vaults::listAccessible(user);
    std::shared_ptr<vh::vault::model::Vault> found;
    if (request.vault_id)
        for (const auto& e : reachable)
            if (e.vault && e.vault->id == *request.vault_id) found = e.vault;
    if (!found) {
        std::size_t named = 0;
        for (const auto& e : reachable)
            if (e.vault && sameName(e.vault->name, request.vault)) {
                if (!found) found = e.vault;
                ++named;
            }
        if (named > 1) return refused(Refusal::VaultAmbiguous);
    }
    if (!found) {
        // An opaque vault (ciphertext held for a key owner elsewhere) holds no files. Said so only to an account that
        // may see its read-outs; to anyone else it is any vault the account doesn't reach.
        if (request.vault_id && vh::vault::opaque::isOpaque(*request.vault_id)) {
            try {
                (void)ops::opaque_vaults::get(user, *request.vault_id);
                return refused(Refusal::Unsupported);
            } catch (const std::exception&) {}
        }
        return refused(Refusal::VaultNotFound);
    }
    const auto& storage = runtime::Deps::get().storageManager;
    auto engine = storage ? storage->getEngine(found->id) : nullptr;
    // Reached, but not served here now (its key is not available on this host): no surface can open it.
    if (!engine) return refused(Refusal::Unavailable);
    return Vault{.id = found->id, .engine = std::move(engine)};
}

std::string folderOf(const std::string& path) {
    const auto parent = std::filesystem::path(path).parent_path();
    return parent.empty() ? std::string("/") : parent.string();
}

// What nothing the account may see at `path` is answered with: not_found where it may know a name is absent (it may
// list the nearest folder it can see), denied elsewhere. ops::fs::check's rule, and the HTTP lanes'.
Outcome absent(const UserPtr& user, const uint32_t vaultId, const std::string& path, const At at) {
    return refused(visibility::mayKnowAbsent(user, vaultId, path) ? Refusal::NotFound : Refusal::Denied, at);
}

// ops::fs::check, as a refusal (nullopt: allowed).
std::optional<Outcome> refusedBy(const UserPtr& user, const uint32_t vaultId, const std::string& path,
                                 const FsAction action, const At at = At::Path) {
    switch (ops::fs::check(user, vaultId, path, action)) {
        case ops::fs::Access::Allowed: return std::nullopt;
        case ops::fs::Access::Missing: return refused(Refusal::NotFound, at);
        case ops::fs::Access::Denied: break;
    }
    return refused(Refusal::Denied, at);
}

// Where a new entry at `path` would go: nullopt when that is a folder the account sees; not_folder for a file it sees
// there; what nothing there is answered with otherwise.
std::optional<Outcome> folderProblem(const UserPtr& user, const uint32_t vaultId, const std::string& path,
                                     const At at) {
    const auto folder = folderOf(path);
    const auto entry = visibility::visibleEntry(user, vaultId, folder);
    if (entry && entry->isDirectory()) return std::nullopt;
    if (entry) return refused(Refusal::NotFolder, at);
    return absent(user, vaultId, folder, at);
}

// A name that is taken: exists when the account sees what takes it, else denied (the one accepted exception: it can't
// be "not found", since nothing may be created there).
Outcome taken(const UserPtr& user, const uint32_t vaultId, const std::string& path, const At at,
              const bool folderIsItsOwnAnswer = false) {
    const auto entry = visibility::visibleEntry(user, vaultId, path);
    if (!entry) return refused(Refusal::Denied, at);
    return refused(folderIsItsOwnAnswer && entry->isDirectory() ? Refusal::IsFolder : Refusal::Exists, at);
}

std::string versionOf(const vh::storage::Generation& generation) {
    auto etag = generation.etag();
    if (etag.size() >= 2 && etag.front() == '"' && etag.back() == '"') etag = etag.substr(1, etag.size() - 2);
    return etag;
}

tool::Entry entryOf(const vh::fs::model::Entry& e) {
    tool::Entry out;
    out.name = e.name;
    out.path = e.path.string();
    out.kind = e.isDirectory() ? tool::Kind::Folder : e.isSymlink() ? tool::Kind::Link : tool::Kind::File;
    out.modified = static_cast<std::int64_t>(e.updated_at);
    // A folder's stored size counts what the account may not see: left out.
    if (const auto* file = dynamic_cast<const vh::fs::model::File*>(&e); file && !e.isSymlink()) {
        out.size = static_cast<std::uint64_t>(file->size_bytes);
        out.version = versionOf(vh::storage::generationOf(*file));
    }
    return out;
}

// A refusal or fault an operation raised, as the agent is told it (a fault logged here, with its detail).
Outcome fromException(const tool::Request& request, const uint32_t vaultId, const At at = At::Path) {
    try {
        throw;
    } catch (const vh::vault::opaque::Refused&) {
        return refused(Refusal::Unsupported, at);
    } catch (const ops::ReadOnly&) {
        return refused(Refusal::ReadOnly, at);
    } catch (const ops::StepUpRequired&) {
        return refused(Refusal::Denied, at);  // an agent never steps up (#359), and an identity gate is the person's
    } catch (const ops::IdentityCheckPaused&) {
        return refused(Refusal::Denied, at);
    } catch (const ops::RecoveryCooldown&) {
        return refused(Refusal::Denied, at);
    } catch (const ops::Denied&) {
        return refused(Refusal::Denied, at);
    } catch (const ops::NotFound&) {
        return refused(Refusal::NotFound, at);
    } catch (const vh::storage::ContentUnavailable&) {
        return refused(Refusal::Unavailable, at);
    } catch (const std::exception& e) {
        log::Registry::fs()->error("[mcp] {} on vault {} failed: {}", std::string(tool::toolName(request.tool)),
                                   vaultId, e.what());
        return refused(Refusal::Failed, at);
    }
}

// ---- fs_list ----------------------------------------------------------------------------------------------------------

// Cursors are this host's own, checked as any input: "n" + kind + hex(name) after an entry of a listing (folders
// first, then by name), "s" + hex(id, 8 digits) + hex(name) after a search result (by name, then id). Both are keys of
// an entry the agent was shown, so a cursor names nothing it couldn't see, and a page after it skips nothing that
// stayed and repeats nothing.
constexpr char kHex[] = "0123456789abcdef";

std::string hex(const std::string_view bytes) {
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto c : bytes) {
        const auto b = static_cast<unsigned char>(c);
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 15]);
    }
    return out;
}

std::optional<std::string> unhex(const std::string_view text) {
    if (text.size() % 2 != 0) return std::nullopt;
    const auto digit = [](const char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    std::string out;
    out.reserve(text.size() / 2);
    for (std::size_t i = 0; i < text.size(); i += 2) {
        const int hi = digit(text[i]), lo = digit(text[i + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out.push_back(static_cast<char>(hi * 16 + lo));
    }
    return out;
}

// A listing's order: folders first, then by name (bytes). Names in one folder are unique.
using ListKey = std::pair<bool, std::string>;  // (not a folder, name)
ListKey listKey(const vh::fs::model::Entry& e) { return {!e.isDirectory(), e.name}; }
std::string listCursor(const ListKey& k) { return std::string("n") + (k.first ? '1' : '0') + hex(k.second); }
std::optional<ListKey> parseListCursor(const std::string& c) {
    if (c.size() < 2 || c[0] != 'n' || (c[1] != '0' && c[1] != '1')) return std::nullopt;
    auto name = unhex(std::string_view(c).substr(2));
    if (!name || name->empty() || name->size() > tool::kMaxNameBytes) return std::nullopt;
    return ListKey{c[1] == '1', std::move(*name)};
}

// A search's order: by name, then by entry id (names repeat across folders).
using SearchKey = std::pair<std::string, uint32_t>;
SearchKey searchKey(const vh::fs::model::Entry& e) { return {e.name, e.id}; }
std::string searchCursor(const SearchKey& k) {
    std::string id(8, '0');
    for (std::size_t i = 0; i < id.size(); ++i) id[i] = kHex[(k.second >> (28 - 4 * i)) & 15];
    return "s" + id + hex(k.first);
}
std::optional<SearchKey> parseSearchCursor(const std::string& c) {
    if (c.size() < 9 || c[0] != 's') return std::nullopt;
    const auto idBytes = unhex(std::string_view(c).substr(1, 8));
    auto name = unhex(std::string_view(c).substr(9));
    if (!idBytes || !name || name->empty() || name->size() > tool::kMaxNameBytes) return std::nullopt;
    uint32_t id = 0;
    for (const auto b : *idBytes) id = (id << 8) | static_cast<unsigned char>(b);
    return SearchKey{std::move(*name), id};
}

template <typename Key>
Outcome page(std::vector<EntryPtr> entries, const tool::Request& request, Key (*keyOf)(const vh::fs::model::Entry&),
             const std::optional<Key>& after, std::string (*cursorOf)(const Key&)) {
    std::ranges::sort(entries, [&](const EntryPtr& a, const EntryPtr& b) { return keyOf(*a) < keyOf(*b); });
    auto it = entries.begin();
    if (after) it = std::ranges::upper_bound(entries, *after, {}, [&](const EntryPtr& e) { return keyOf(*e); });
    Outcome out;
    out.kind = tool::Kind::Folder;
    for (; it != entries.end() && out.entries.size() < request.limit; ++it) out.entries.push_back(entryOf(**it));
    if (it != entries.end() && !out.entries.empty()) out.next_cursor = cursorOf(keyOf(**std::prev(it)));
    return out;
}

Outcome list(const UserPtr& user, const Vault& vault, const tool::Request& request) {
    const auto entry = visibility::visibleEntry(user, vault.id, request.path);
    if (!entry) return absent(user, vault.id, request.path, At::Path);
    const bool folder = entry->isDirectory();
    // A folder's entries need List on it; a file or link alone is its metadata, which needs Read (`vh fs ls`).
    if (auto no = refusedBy(user, vault.id, request.path, folder ? FsAction::List : FsAction::Read)) return *no;
    if (!folder) {
        Outcome out;
        out.kind = entry->isSymlink() ? tool::Kind::Link : tool::Kind::File;
        out.entries.push_back(entryOf(*entry));
        return out;
    }

    const auto& cache = runtime::Deps::get().fsCache;
    if (request.search.empty()) {
        std::optional<ListKey> after;
        if (!request.cursor.empty() && !(after = parseListCursor(request.cursor))) return refused(Refusal::BadCursor);
        return page<ListKey>(visibility::visibleChildren(user, entry, cache->listDir(entry->id, false)), request,
                             &listKey, after, &listCursor);
    }

    std::optional<SearchKey> after;
    if (!request.cursor.empty() && !(after = parseSearchCursor(request.cursor))) return refused(Refusal::BadCursor);
    // Breadth first through the folders the account may see and list; a "no" here is an answer, never logged.
    const auto judge = vh::rbac::fs::subtree::forAccount(user, vault.id);
    std::vector<EntryPtr> found;
    std::deque<EntryPtr> folders{entry};
    while (!folders.empty()) {
        const auto current = folders.front();
        folders.pop_front();
        for (auto& child : visibility::visibleChildren(user, current, cache->listDir(current->id, false))) {
            if (child->isDirectory() && judge.allows(FsAction::List, child->path, true, true)) folders.push_back(child);
            if (tool::matchesSearch(request.search, child->name)) found.push_back(std::move(child));
        }
    }
    return page<SearchKey>(std::move(found), request, &searchKey, after, &searchCursor);
}

// ---- fs_read ----------------------------------------------------------------------------------------------------------

Outcome read(const UserPtr& user, const Vault& vault, const tool::Request& request) {
    const auto entry = visibility::visibleEntry(user, vault.id, request.path);
    if (!entry) return absent(user, vault.id, request.path, At::Path);
    if (entry->isDirectory()) return refused(Refusal::IsFolder);
    if (entry->isSymlink()) return refused(Refusal::IsLink);
    if (auto no = refusedBy(user, vault.id, request.path, FsAction::Read)) return *no;
    const auto file = std::dynamic_pointer_cast<vh::fs::model::File>(entry);
    if (!file) return refused(Refusal::Failed);

    // Strict: the whole generation is authenticated before a byte is returned (a range of a GCM message has no tag of
    // its own, and an agent can't be told afterwards to discard what it read).
    std::unique_ptr<vh::storage::PlaintextReader> reader;
    try {
        reader = vault.engine->openPlaintextReader(file, {.integrity = vh::storage::IntegrityPolicy::Strict});
    } catch (const vh::storage::ContentUnavailable&) {
        return refused(Refusal::Unavailable);
    }
    Outcome out;
    out.size = reader->size();
    out.version = versionOf(reader->generation());
    if (request.offset < out.size) {
        const auto want = static_cast<std::size_t>(std::min<std::uint64_t>(request.length, out.size - request.offset));
        out.bytes.resize(want);
        try {
            const auto n = reader->read(request.offset,
                                        std::span(reinterpret_cast<std::uint8_t*>(out.bytes.data()), want));
            out.bytes.resize(n);
        } catch (const vh::storage::IntegrityError& e) {
            log::Registry::audit()->warn("mcp fs_read: {} vault {} {}: integrity check failed: {}", user->name(),
                                         vault.id, log::file(file->id, request.path), e.what());
            return refused(Refusal::Failed);
        }
    }
    log::Registry::audit()->info("mcp fs_read: {} read vault {} {} ({}+{} bytes)", user->name(), vault.id,
                                 log::file(file->id, request.path), request.offset, out.bytes.size());
    return out;
}

// ---- fs_write ---------------------------------------------------------------------------------------------------------

std::function<void()>& beforeWriteCommit() {
    static std::function<void()> hook;
    return hook;
}

Outcome write(const UserPtr& user, const Vault& vault, const tool::Request& request) {
    std::optional<std::string> base;
    if (request.replace_version) {
        // Replace only the version the agent read: Overwrite, then the version, then a compare-and-swap at the commit.
        const auto entry = visibility::visibleEntry(user, vault.id, request.path);
        if (!entry) return absent(user, vault.id, request.path, At::Path);
        if (entry->isDirectory()) return refused(Refusal::IsFolder);
        if (entry->isSymlink()) return refused(Refusal::IsLink);
        if (auto no = refusedBy(user, vault.id, request.path, FsAction::Overwrite)) return *no;
        const auto file = std::dynamic_pointer_cast<vh::fs::model::File>(entry);
        if (!file) return refused(Refusal::Failed);
        const auto generation = vh::storage::generationOf(*file);
        if (versionOf(generation) != *request.replace_version) return refused(Refusal::Changed);
        base = generation.sourceId();
    } else {
        if (auto no = refusedBy(user, vault.id, request.path, FsAction::Write)) return *no;
        // Never a missing folder made on the way: the agent makes it with fs_mkdir.
        if (auto problem = folderProblem(user, vault.id, request.path, At::PathFolder)) return *problem;
    }
    if (request.data.size() > config::Registry::get().websocket.max_upload_size_bytes)
        return refused(Refusal::TooLarge);
    if (vault.engine->freeSpace() < request.data.size()) return refused(Refusal::NoSpace);
    if (const auto& hook = beforeWriteCommit()) hook();

    try {
        const auto file = ops::fs::commitPlaintext(
            user, {.vault_id = vault.id, .path = request.path, .base = base,
                   .bytes = std::vector<std::uint8_t>(request.data.begin(), request.data.end())});
        Outcome out;
        if (file) out.entry = entryOf(*file);
        return out;
    } catch (const ops::fs::ContentConflict&) {
        return refused(Refusal::Changed);  // another write (or the mount) between the compare and the commit
    } catch (const ops::Conflict&) {
        return taken(user, vault.id, request.path, At::Path, true);
    } catch (const ops::NotFound&) {
        return refused(Refusal::NotFound, At::PathFolder);  // the folder went meanwhile
    } catch (...) {
        return fromException(request, vault.id);
    }
}

// ---- fs_mkdir ---------------------------------------------------------------------------------------------------------

Outcome mkdir(const UserPtr& user, const Vault& vault, const tool::Request& request) {
    if (auto problem = folderProblem(user, vault.id, request.path, At::PathFolder)) return *problem;
    try {
        ops::fs::mkdir(user, vault.id, request.path);
    } catch (const ops::Conflict&) {
        return taken(user, vault.id, request.path, At::Path);
    } catch (const ops::NotFound&) {
        return refused(Refusal::NotFound, At::PathFolder);
    } catch (...) {
        return fromException(request, vault.id);
    }
    Outcome out;
    if (const auto made = visibility::visibleEntry(user, vault.id, request.path)) out.entry = entryOf(*made);
    return out;
}

// ---- fs_copy, fs_rename -----------------------------------------------------------------------------------------------

// What a copy, move or rename that failed is answered with.
Outcome transferRefusal(const UserPtr& user, const Vault& vault, const tool::Request& request) {
    try {
        throw;
    } catch (const ops::Conflict&) {
        return taken(user, vault.id, request.to, At::To);
    } catch (const ops::Invalid&) {
        return refused(Refusal::IntoItself, At::To);
    } catch (const ops::NotFound&) {
        // The source (gone, or never there for the account), or the destination's folder.
        if (!visibility::visibleEntry(user, vault.id, request.path))
            return absent(user, vault.id, request.path, At::Path);
        if (auto problem = folderProblem(user, vault.id, request.to, At::ToFolder)) return *problem;
        return refused(Refusal::NotFound, At::ToFolder);
    } catch (const vh::storage::CopyFailed& e) {
        switch (e.error) {
            case ENOSPC: return refused(Refusal::NoSpace);
            case ENODATA: return refused(Refusal::Unavailable);
            case EINVAL: return refused(Refusal::IsLink);  // a link in it points outside the vault
            default: break;
        }
        log::Registry::fs()->error("[mcp] {} on vault {} failed: {}", std::string(tool::toolName(request.tool)),
                                   vault.id, e.what());
        return refused(Refusal::Failed);
    } catch (...) {
        return fromException(request, vault.id);
    }
}

Outcome transfer(const UserPtr& user, const Vault& vault, const tool::Request& request) {
    const bool copy = request.tool == tool::Tool::Copy;
    const auto source = visibility::visibleEntry(user, vault.id, request.path);
    if (!source) return absent(user, vault.id, request.path, At::Path);
    if (auto problem = folderProblem(user, vault.id, request.to, At::ToFolder)) return *problem;
    try {
        if (copy) ops::fs::copy(user, vault.id, request.path, request.to);
        // Within one folder it is a rename (the Rename permission), into another a move, as `vh fs mv`.
        else if (folderOf(request.path) == folderOf(request.to))
            ops::fs::rename(user, vault.id, request.path, request.to);
        else ops::fs::move(user, vault.id, request.path, request.to);
    } catch (...) {
        return transferRefusal(user, vault, request);
    }
    Outcome out;
    if (const auto made = visibility::visibleEntry(user, vault.id, request.to)) out.entry = entryOf(*made);
    return out;
}

// ---- fs_delete --------------------------------------------------------------------------------------------------------

Outcome remove(const UserPtr& user, const Vault& vault, const tool::Request& request) {
    if (auto no = refusedBy(user, vault.id, request.path, FsAction::Delete)) return *no;
    const auto& cache = runtime::Deps::get().fsCache;
    const auto entry = visibility::visibleEntry(user, vault.id, request.path);
    if (!entry) return absent(user, vault.id, request.path, At::Path);
    if (entry->isDirectory() && !request.recursive) {
        auto children = cache->listDir(entry->id, false);
        if (!children.empty()) {
            // What the account sees in it decides: a folder holding only hidden entries is refused like any other
            // refusal (ops::fs::remove would refuse it with recursive too), never "not empty".
            const bool seen = !visibility::visibleChildren(user, entry, std::move(children)).empty();
            return refused(seen ? Refusal::NotEmpty : Refusal::Denied);
        }
    }
    try {
        ops::fs::remove(user, vault.id, request.path);
    } catch (...) {
        return fromException(request, vault.id);
    }
    Outcome out;
    out.trashed = !entry->isSymlink();  // files go to the trash, a folder's files too; a link is deleted
    return out;
}

}

vh::mcp::fs::Outcome execute(const UserPtr& user, const vh::mcp::fs::Request& request) {
    namespace d = file_tools_detail;
    using vh::mcp::fs::Tool;
    uint32_t vaultId = 0;
    try {
        if (!user || !user->authorizing()) return d::refused(vh::mcp::fs::Refusal::Denied);
        auto resolved = d::vaultFor(user, request);
        if (auto* refusal = std::get_if<vh::mcp::fs::Outcome>(&resolved)) return std::move(*refusal);
        const auto& vault = std::get<d::Vault>(resolved);
        vaultId = vault.id;
        switch (request.tool) {
            case Tool::List: return d::list(user, vault, request);
            case Tool::Read: return d::read(user, vault, request);
            case Tool::Write: return d::write(user, vault, request);
            case Tool::Mkdir: return d::mkdir(user, vault, request);
            case Tool::Copy:
            case Tool::Rename: return d::transfer(user, vault, request);
            case Tool::Delete: return d::remove(user, vault, request);
        }
        return d::refused(vh::mcp::fs::Refusal::Unsupported);
    } catch (...) {
        return d::fromException(request, vaultId);
    }
}

Json run(const UserPtr& user, const vh::mcp::fs::Request& request, const std::string& origin) {
    std::optional<log::AuditOrigin> audit;
    if (!origin.empty()) audit.emplace(origin);
    const shell::AgentCallScope agent;
    const vh::auth::stepup::Scope stepUp(vh::auth::stepup::Channel::Agent);  // #359: agents never step up
    return vh::mcp::fs::finish(request, execute(user, request));
}

void setBeforeWriteCommitForTesting(std::function<void()> hook) {
    file_tools_detail::beforeWriteCommit() = std::move(hook);
}

Json callLocal(const UserPtr& user, const std::string& tool, const Json& arguments) {
    auto prepared = vh::mcp::fs::prepare(tool, arguments, local_files::options(shell::CommandEffect::Destructive));
    if (auto* finished = std::get_if<Json>(&prepared)) return std::move(*finished);
    const auto& request = std::get<vh::mcp::fs::Request>(prepared);
    if (!user || !user->authorizing()) return local_files::errorResult("this account can no longer act");
    return run(user, request, {});
}

}
