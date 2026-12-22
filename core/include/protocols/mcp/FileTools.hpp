#pragma once

#include "protocols/mcp/LocalFiles.hpp"  // the definitions both transports list, the local request's shape
#include "rbac/identities/Fwd.hpp"

#include "mcp/fs/Contract.hpp"

#include <nlohmann/json.hpp>

#include <functional>
#include <memory>
#include <string>

// The file tools AI apps get over MCP (fs_list, fs_read, fs_write, fs_mkdir, fs_copy, fs_rename, fs_delete), served
// by the daemon for both transports: the remote /mcp (protocols/mcp/HttpTransport) and the local `vh mcp`, whose calls
// reach the daemon through the control socket (protocols/shell/Server, LocalFiles.hpp). vl-mcp checks a call, runs its
// flow (vh::mcp::fs::run: which vault, which refusal first, hidden equals missing, taken names, not empty, the version
// compare, listing order, cursors, search) and writes its result. This file is the flow's host for the account the
// agent acts for: the vaults it reaches (ops::vaults::listAccessible), what it sees (rbac::fs::visibility), what it may
// do (ops::fs::check), and every change through the operation layer every other surface uses (ops::fs: its permission
// checks, path rules on what a folder carries, mirror gate, pending changes on a Live mirror, audit and early sync).
// Nothing here decides a permission or an answer of its own.
//
// What the host adds to the flow:
//   - Vaults are named by id or name (they have no uid); one the account reaches whose key isn't here is unavailable;
//     an opaque vault that the account may see the read-outs of is unsupported (by id only).
//   - Hidden is missing, seen as the server's other surfaces see it: an entry by its own Lookup, inside a folder the
//     account may not list too (vl-rbac's Seeing::EntryAlone).
//   - fs_read authenticates the whole generation before a byte is returned (Strict) and audits the read; fs_write
//     refuses above the upload limit (too_large) and above the vault's free space (no_space); a delete without
//     `recursive` is checked again under the lock it holds (not_empty when something the account sees arrived).
//   - Refusals the operation layer raises are typed (vl-mcp's Refusal); a fault is "failed", logged here with its
//     detail.
namespace vh::protocols::mcp::files {

using Json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;

// Runs a request vl-mcp's prepare made, as `user` (vh::mcp::fs::run over this daemon). Never throws: a fault is
// Refusal::Failed (logged).
[[nodiscard]] vh::mcp::fs::Outcome execute(const UserPtr& user, const vh::mcp::fs::Request& request);

// execute and finish on this thread under an agent's scopes: shell::AgentCallScope, an Agent step-up scope (an agent
// never steps up) and, when `origin` isn't empty, its log::AuditOrigin. Both transports end here.
[[nodiscard]] Json run(const UserPtr& user, const vh::mcp::fs::Request& request, const std::string& origin);

// The local `vh mcp`'s call, as the control socket hands it over (protocols/shell/Server): checked again with
// vl-mcp's prepare (the client is not trusted to have checked it; the local `vh mcp` has no ceiling), then run as the
// peer-UID account.
[[nodiscard]] Json callLocal(const UserPtr& user, const std::string& tool, const Json& arguments);

// Tests: runs between fs_write's version compare and its commit (a concurrent change lands there). Empty: none.
void setBeforeWriteCommitForTesting(std::function<void()> hook);

// Tests: the next operation named `op` ("read", "create", "replace", "mkdir", "copy", "rename", "move", "remove") answers
// `refusal` instead of running, once (the conformance table's `inject`). An empty `op` clears it.
void refuseNextForTesting(std::string op, vh::mcp::fs::Refusal refusal);

}
