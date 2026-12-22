#pragma once

#include "fs/Fwd.hpp"
#include "rbac/identities/Fwd.hpp"
#include "rbac/fs/tree/Rules.hpp"
#include "storage/Fwd.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>

// The daemon as a host of vl-rbac's tree rules (rbac/fs/tree/Rules.hpp: hidden equals missing, mayKnowAbsent, and what
// a folder carries when it is deleted, renamed, moved or copied). The rules are the library's; the daemon gives them
// its tree (the cache of the entries table) and its judges (an account through the resolver here; a linked server's
// submission in ops/Fs.cpp). Nothing here decides anything.
//
// Users: ops::fs (remove, move, rename, copy, check), FUSE rename (fuse/Bridge.cpp), rbac::fs::visibility::mayKnowAbsent
// and the AI file tools (protocols/mcp/FileTools.cpp). Daemon-internal callers (sync, the manifest applier, restore,
// remote detach) never ask.
namespace vh::rbac::fs::cache_tree {

// An account on one vault, through the daemon's resolver (rbac::resolver::Vault::has, denials not logged: a "no" is an
// answer here) and visibility::overridesMayReach.
[[nodiscard]] tree::Judge forAccount(const std::shared_ptr<rbac::identities::User>& user, uint32_t vaultId);

// The vault's entries as the cache holds them: `at` is fs::cache::Registry::getEntry, `children` listDir(id, false),
// `below` one cached subtree listing, listDir(id, true), counted for walksForTesting.
[[nodiscard]] tree::Tree over(const std::shared_ptr<storage::Engine>& engine);

// A vault path as the rules take it: "/" for the root, no trailing '/', no "." or "..".
[[nodiscard]] std::string pathOf(const std::filesystem::path& vaultPath);

// An entry as the rules see it: its vault path and whether it is a folder.
[[nodiscard]] tree::Node nodeOf(const vh::fs::model::Entry& entry);

// How many subtree listings `over`'s trees made in this process: tests prove a vault without path rules is never
// walked.
[[nodiscard]] uint64_t walksForTesting() noexcept;

}
