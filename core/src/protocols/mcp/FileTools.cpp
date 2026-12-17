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
#include "rbac/fs/Visibility.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/model/Vault.hpp"
#include "vault/opaque/Gate.hpp"

#include "mcp/fs/Flow.hpp"
#include "mcp/fs/Tools.hpp"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace vh::protocols::mcp::files {

// Named, not anonymous: the unity build joins this file with others that have helpers of the same names.
namespace file_tools_detail {

namespace tool = vh::mcp::fs;
using tool::Refusal;
using FsAction = vh::rbac::permission::vault::FilesystemAction;
using EntryPtr = std::shared_ptr<vh::fs::model::Entry>;
using EnginePtr = std::shared_ptr<vh::storage::Engine>;
namespace visibility = vh::rbac::fs::visibility;

FsAction actionOf(const tool::Action action) {
    switch (action) {
        case tool::Action::List: return FsAction::List;
        case tool::Action::Read: return FsAction::Read;
        case tool::Action::Write: return FsAction::Write;
        case tool::Action::Overwrite: return FsAction::Overwrite;
        case tool::Action::Touch: return FsAction::Touch;
        case tool::Action::Copy: return FsAction::Copy;
        case tool::Action::Move: return FsAction::Move;
        case tool::Action::Rename: return FsAction::Rename;
        case tool::Action::Delete: return FsAction::Delete;
    }
    return FsAction::Lookup;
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
    out.id = std::to_string(e.id);
    // A folder's stored size counts what the account may not see: left out.
    if (const auto* file = dynamic_cast<const vh::fs::model::File*>(&e); file && !e.isSymlink()) {
        out.size = static_cast<std::uint64_t>(file->size_bytes);
        out.version = versionOf(vh::storage::generationOf(*file));
    }
    return out;
}

// A refusal or fault an operation raised, as the agent is told it (a fault logged here, with its detail).
Refusal fromException(const tool::Request& request, const uint32_t vaultId) {
    try {
        throw;
    } catch (const vh::vault::opaque::Refused&) {
        return Refusal::Unsupported;
    } catch (const ops::ReadOnly&) {
        return Refusal::ReadOnly;
    } catch (const ops::StepUpRequired&) {
        return Refusal::Denied;  // an agent never steps up (#359), and an identity gate is the person's
    } catch (const ops::IdentityCheckPaused&) {
        return Refusal::Denied;
    } catch (const ops::RecoveryCooldown&) {
        return Refusal::Denied;
    } catch (const ops::Denied&) {
        return Refusal::Denied;
    } catch (const ops::NotFound&) {
        return Refusal::NotFound;
    } catch (const vh::storage::ContentUnavailable&) {
        return Refusal::Unavailable;
    } catch (const std::exception& e) {
        log::Registry::fs()->error("[mcp] {} on vault {} failed: {}", std::string(tool::toolName(request.tool)),
                                   vaultId, e.what());
        return Refusal::Failed;
    }
}

bool asciiSame(const std::string_view a, const std::string_view b) {
    const auto lower = [](const char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
    return std::ranges::equal(a, b, [&](const char x, const char y) { return lower(x) == lower(y); });
}

tool::Change refusedChange(const Refusal refusal) {
    tool::Change out;
    out.refusal = refusal;
    return out;
}

std::function<void()>& beforeWriteCommit() {
    static std::function<void()> hook;
    return hook;
}

// Tests: one refusal an operation answers instead of running (the conformance table's `inject`).
std::optional<std::pair<std::string, Refusal>>& injected() {
    static std::optional<std::pair<std::string, Refusal>> next;
    return next;
}

std::optional<Refusal> takeInjected(const std::string_view op) {
    auto& next = injected();
    if (!next || next->first != op) return std::nullopt;
    const auto refusal = next->second;
    next.reset();
    return refusal;
}

// vl-mcp's flow (mcp/fs/Flow.hpp) decides the order of the questions and the answers; this host answers them for one
// account with the daemon's own code: the vaults it reaches, rbac::fs::visibility for what it sees, ops::fs::check for
// what it may do, and ops::fs and the engine for every change, each of which checks again what it needs (under the
// engine's lock where the answer could change meanwhile). Nothing here decides a permission.
class ServerHost final : public tool::Host {
public:
    ServerHost(UserPtr user, const tool::Request& request) : user_(std::move(user)), request_(request) {}

    // The first exception a question raised (the flow answers it as failed): the typed refusal it stands for.
    [[nodiscard]] std::optional<Refusal> fault() const {
        if (!fault_) return std::nullopt;
        try {
            std::rethrow_exception(fault_);
        } catch (...) {
            return fromException(request_, vaultId_);
        }
    }

    std::vector<tool::Vault> vaults() override {
        return asked([&] {
            std::vector<tool::Vault> out;
            const auto& storage = runtime::Deps::get().storageManager;
            bool named = false;
            for (const auto& e : ops::vaults::listAccessible(user_)) {
                if (!e.vault) continue;
                tool::Vault v;
                v.number = e.vault->id;
                v.name = e.vault->name;
                // Reached, but not served here now (its key is not available on this host): no surface can open it.
                if (!storage || !storage->getEngine(e.vault->id)) v.state = tool::VaultState::Unavailable;
                named = named || asciiSame(v.name, request_.vault);
                out.push_back(std::move(v));
            }
            // An opaque vault (ciphertext held for a key owner elsewhere) holds no files. Said so only to an account
            // that may see its read-outs, by number and only where no vault it reaches has that name; to anyone else
            // it is any vault the account doesn't reach.
            if (request_.vault_id && !named && vh::vault::opaque::isOpaque(*request_.vault_id) &&
                std::ranges::none_of(out, [&](const tool::Vault& v) { return v.number == request_.vault_id; })) {
                try {
                    (void)ops::opaque_vaults::get(user_, *request_.vault_id);
                    out.push_back({.number = *request_.vault_id, .state = tool::VaultState::Unsupported});
                } catch (const std::exception&) {}
            }
            return out;
        });
    }

    std::optional<tool::Entry> visible(const tool::Vault& vault, const std::string& path) override {
        return asked([&]() -> std::optional<tool::Entry> {
            const auto entry = visibility::visibleEntry(user_, idOf(vault), path);
            if (!entry) return std::nullopt;
            return handOut(entry);
        });
    }

    std::vector<tool::Entry> children(const tool::Vault& vault, const tool::Entry& folder) override {
        return asked([&] {
            std::vector<tool::Entry> out;
            (void)idOf(vault);
            const auto dir = held(folder);
            if (!dir) return out;
            const auto& cache = runtime::Deps::get().fsCache;
            for (const auto& child : visibility::visibleChildren(user_, dir, cache->listDir(dir->id, false)))
                out.push_back(handOut(child));
            return out;
        });
    }

    bool hasAnyChild(const tool::Vault& vault, const tool::Entry& folder) override {
        return asked([&] {
            (void)idOf(vault);
            const auto dir = held(folder);
            return dir && !runtime::Deps::get().fsCache->listDir(dir->id, false).empty();
        });
    }

    bool allowed(const tool::Vault& vault, const tool::Action action, const std::string& path, bool,
                 tool::Kind) override {
        return asked([&] {
            // ops::fs::check: the action on the entry there (which the flow has seen), or for Write and Touch the
            // create rule, whatever is there. A search asks List of every folder it walks: a "no" there is an answer,
            // not a refused request, so it isn't logged.
            std::optional<vh::rbac::resolver::vault::QuietFilesystemDenials> quiet;
            if (!request_.search.empty() && path != request_.path) quiet.emplace();
            return ops::fs::check(user_, idOf(vault), path, actionOf(action)) == ops::fs::Access::Allowed;
        });
    }

    bool mayKnowAbsent(const tool::Vault& vault, const std::string& path) override {
        return asked([&] { return visibility::mayKnowAbsent(user_, idOf(vault), path); });
    }

    tool::Bytes read(const tool::Vault& vault, const tool::Entry& entry, const std::uint64_t offset,
                     const std::uint64_t length) override {
        tool::Bytes out;
        const auto id = idOf(vault);
        try {
            if (const auto refusal = takeInjected("read")) {
                out.refusal = *refusal;
                return out;
            }
            const auto file = std::dynamic_pointer_cast<vh::fs::model::File>(held(entry));
            if (!file) {
                out.refusal = Refusal::Failed;
                return out;
            }
            // Strict: the whole generation is authenticated before a byte is returned (a range of a GCM message has
            // no tag of its own, and an agent can't be told afterwards to discard what it read).
            const auto reader =
                engineOf(id)->openPlaintextReader(file, {.integrity = vh::storage::IntegrityPolicy::Strict});
            out.size = reader->size();
            out.version = versionOf(reader->generation());
            if (offset < out.size) {
                const auto want = static_cast<std::size_t>(std::min<std::uint64_t>(length, out.size - offset));
                out.bytes.resize(want);
                try {
                    const auto n =
                        reader->read(offset, std::span(reinterpret_cast<std::uint8_t*>(out.bytes.data()), want));
                    out.bytes.resize(n);
                } catch (const vh::storage::IntegrityError& e) {
                    log::Registry::audit()->warn("mcp fs_read: {} vault {} {}: integrity check failed: {}",
                                                 user_->name(), id, log::file(file->id, entry.path), e.what());
                    return {.refusal = Refusal::Failed};
                }
            }
            log::Registry::audit()->info("mcp fs_read: {} read vault {} {} ({}+{} bytes)", user_->name(), id,
                                         log::file(file->id, entry.path), offset, out.bytes.size());
            return out;
        } catch (...) {
            return {.refusal = fromException(request_, id)};
        }
    }

    tool::Change create(const tool::Vault& vault, const std::string& path, const std::string& data) override {
        return commit(vault, path, std::nullopt, data, "create");
    }

    tool::Change replace(const tool::Vault& vault, const tool::Entry& file, const std::string&,
                         const std::string& data) override {
        // The generation the flow compared the agent's version with: committed only while the file still has it.
        const auto compared = std::dynamic_pointer_cast<vh::fs::model::File>(held(file));
        if (!compared) return refusedChange(Refusal::Failed);
        return commit(vault, file.path, vh::storage::generationOf(*compared).sourceId(), data, "replace");
    }

    tool::Change mkdir(const tool::Vault& vault, const std::string& path) override {
        const auto id = idOf(vault);
        try {
            if (const auto refusal = takeInjected("mkdir")) return refusedChange(*refusal);
            ops::fs::mkdir(user_, id, path);
        } catch (const ops::Conflict&) {
            return refusedChange(Refusal::Exists);
        } catch (const ops::NotFound&) {
            return refusedChange(Refusal::NotFound);
        } catch (...) {
            return refusedChange(fromException(request_, id));
        }
        return made(id, path);
    }

    tool::Change copy(const tool::Vault& vault, const tool::Entry& source, const std::string& to) override {
        return transfer(vault, to, "copy", [&](const uint32_t id) { ops::fs::copy(user_, id, source.path, to); });
    }

    tool::Change rename(const tool::Vault& vault, const tool::Entry& source, const std::string& to) override {
        return transfer(vault, to, "rename", [&](const uint32_t id) { ops::fs::rename(user_, id, source.path, to); });
    }

    tool::Change move(const tool::Vault& vault, const tool::Entry& source, const std::string& to) override {
        return transfer(vault, to, "move", [&](const uint32_t id) { ops::fs::move(user_, id, source.path, to); });
    }

    tool::Change remove(const tool::Vault& vault, const tool::Entry& entry, const bool recursive) override {
        const auto id = idOf(vault);
        try {
            if (const auto refusal = takeInjected("remove")) return refusedChange(*refusal);
            ops::fs::remove(user_, id, entry.path,
                            recursive ? ops::fs::RemoveFolder::WithContents : ops::fs::RemoveFolder::OnlyIfEmpty);
        } catch (const ops::fs::NotEmpty&) {
            return refusedChange(Refusal::NotEmpty);  // something the account sees arrived meanwhile
        } catch (...) {
            return refusedChange(fromException(request_, id));
        }
        tool::Change out;
        out.trashed = entry.kind != tool::Kind::Link;  // files go to the trash, a folder's files too; a link is deleted
        return out;
    }

private:
    UserPtr user_;
    const tool::Request& request_;
    uint32_t vaultId_{0};
    std::exception_ptr fault_;
    // The entries handed to the flow, by their id: the flow passes them back, and a change acts on the entry it saw.
    std::unordered_map<std::string, EntryPtr> handed_;

    // A question's answer; its exception kept (the first one) for fault(), then rethrown for the flow.
    template <typename F>
    auto asked(F&& f) -> decltype(f()) {
        try {
            return f();
        } catch (...) {
            if (!fault_) fault_ = std::current_exception();
            throw;
        }
    }

    uint32_t idOf(const tool::Vault& vault) {
        vaultId_ = vault.number.value_or(0);
        return vaultId_;
    }

    static EnginePtr engineOf(const uint32_t id) {
        const auto& storage = runtime::Deps::get().storageManager;
        auto engine = storage ? storage->getEngine(id) : nullptr;
        if (!engine) throw ops::NotFound("No storage engine found for vault with ID: " + std::to_string(id));
        return engine;
    }

    tool::Entry handOut(const EntryPtr& entry) {
        auto out = entryOf(*entry);
        handed_[out.id] = entry;
        return out;
    }

    [[nodiscard]] EntryPtr held(const tool::Entry& entry) const {
        const auto it = handed_.find(entry.id);
        return it == handed_.end() ? nullptr : it->second;
    }

    tool::Change made(const uint32_t id, const std::string& path) {
        tool::Change out;
        if (const auto entry = visibility::visibleEntry(user_, id, path)) out.entry = entryOf(*entry);
        return out;
    }

    tool::Change commit(const tool::Vault& vault, const std::string& path, std::optional<std::string> base,
                        const std::string& data, const std::string_view op) {
        const auto id = idOf(vault);
        try {
            if (const auto refusal = takeInjected(op)) return refusedChange(*refusal);
            if (data.size() > config::Registry::get().websocket.max_upload_size_bytes)
                return refusedChange(Refusal::TooLarge);
            if (engineOf(id)->freeSpace() < data.size()) return refusedChange(Refusal::NoSpace);
            if (const auto& hook = beforeWriteCommit()) hook();
            const auto file = ops::fs::commitPlaintext(
                user_, {.vault_id = id, .path = path, .base = std::move(base),
                        .bytes = std::vector<std::uint8_t>(data.begin(), data.end())});
            tool::Change out;
            if (file) out.entry = entryOf(*file);
            return out;
        } catch (const ops::fs::ContentConflict&) {
            return refusedChange(Refusal::Changed);  // another write (or the mount) between the compare and the commit
        } catch (const ops::Conflict&) {
            return refusedChange(Refusal::Exists);
        } catch (const ops::NotFound&) {
            return refusedChange(Refusal::NotFound);  // the folder went meanwhile
        } catch (...) {
            return refusedChange(fromException(request_, id));
        }
    }

    template <typename Op>
    tool::Change transfer(const tool::Vault& vault, const std::string& to, const std::string_view op, Op&& run) {
        const auto id = idOf(vault);
        try {
            if (const auto refusal = takeInjected(op)) return refusedChange(*refusal);
            run(id);
        } catch (const ops::Conflict&) {
            return refusedChange(Refusal::Exists);
        } catch (const ops::Invalid&) {
            return refusedChange(Refusal::IntoItself);
        } catch (const ops::NotFound&) {
            return refusedChange(Refusal::NotFound);  // the source (gone meanwhile), or the destination's folder
        } catch (const vh::storage::CopyFailed& e) {
            switch (e.error) {
                case ENOSPC: return refusedChange(Refusal::NoSpace);
                case ENODATA: return refusedChange(Refusal::Unavailable);
                case EINVAL: return refusedChange(Refusal::IsLink);  // a link in it points outside the vault
                default: break;
            }
            log::Registry::fs()->error("[mcp] {} on vault {} failed: {}",
                                       std::string(tool::toolName(request_.tool)), id, e.what());
            return refusedChange(Refusal::Failed);
        } catch (...) {
            return refusedChange(fromException(request_, id));
        }
        return made(id, to);
    }
};

}

vh::mcp::fs::Outcome execute(const UserPtr& user, const vh::mcp::fs::Request& request) {
    namespace d = file_tools_detail;
    vh::mcp::fs::Outcome out;
    if (!user || !user->authorizing()) {
        out.refusal = vh::mcp::fs::Refusal::Denied;
        return out;
    }
    d::ServerHost host(user, request);
    out = vh::mcp::fs::run(host, request);
    // A question that threw ends the flow as failed: answered with the refusal its exception stands for.
    if (out.refusal == vh::mcp::fs::Refusal::Failed)
        if (const auto refusal = host.fault()) {
            out = {};
            out.refusal = *refusal;
        }
    return out;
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

void refuseNextForTesting(std::string op, const vh::mcp::fs::Refusal refusal) {
    if (op.empty()) file_tools_detail::injected().reset();
    else file_tools_detail::injected() = std::make_pair(std::move(op), refusal);
}

Json callLocal(const UserPtr& user, const std::string& tool, const Json& arguments) {
    auto prepared = vh::mcp::fs::prepare(tool, arguments, local_files::options(shell::CommandEffect::Destructive));
    if (auto* finished = std::get_if<Json>(&prepared)) return std::move(*finished);
    const auto& request = std::get<vh::mcp::fs::Request>(prepared);
    if (!user || !user->authorizing()) return local_files::errorResult("this account can no longer act");
    return run(user, request, {});
}

}
