#pragma once

#include "protocols/mcp/LocalFiles.hpp"  // the definitions both transports list, the local request's shape
#include "rbac/identities/Fwd.hpp"

#include "mcp/fs/Contract.hpp"

#include <nlohmann/json.hpp>

#include <functional>
#include <memory>
#include <string>

// The file tools AI apps get over MCP (fs_list, fs_read, fs_write, fs_mkdir, fs_copy, fs_rename, fs_delete), executed
// by the daemon for both transports: the remote /mcp (protocols/mcp/HttpTransport) and the local `vh mcp`, whose calls
// reach the daemon through the control socket (protocols/shell/Server, LocalFiles.hpp). vl-mcp checks a call and writes
// its result; everything between is here, as the account the agent acts for, through the operation layer every other
// surface uses (ops::fs: its permission checks, path rules on what a folder carries, mirror gate, pending changes on a
// Live mirror, audit and early sync; rbac::fs::visibility for what the account may see). Nothing here decides a
// permission of its own.
//
// What the agent is told:
//   - The vault: an id or a name among the vaults the account reaches (ops::vaults::listAccessible), a name matched
//     regardless of ASCII case as Desktop matches it. Anything else is vault_not_found, whether it exists or not; an
//     opaque vault that the account may see the read-outs of is unsupported (it holds no files).
//   - Hidden is missing: an entry the account may not see is answered exactly as nothing at its path (not_found where
//     it may know a name is absent, denied elsewhere: rbac::fs::visibility::mayKnowAbsent), in every refusal, count
//     and cursor. A listing leaves it out, a search never walks into a folder the account may not list, a folder
//     holding only what the account may not see is not "not empty". One exception, accepted: creating onto a name a
//     hidden entry takes fails, as denied (never "exists").
//   - Refusals are typed (vl-mcp's Refusal); a fault is "failed", logged here with its detail.
namespace vh::protocols::mcp::files {

using Json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;

// Executes a request vl-mcp's prepare made, as `user`. Never throws: a fault is Refusal::Failed (logged).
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

}
