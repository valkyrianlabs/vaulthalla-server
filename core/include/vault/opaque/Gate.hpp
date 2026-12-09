#pragma once

#include "ops/Error.hpp"

#include <cerrno>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The gate of an opaque vault (#553, part of #552; .claude/context/opaque-vaults.md): a vault this node hosts as
// ciphertext only, for a key owner elsewhere. It has no usable keys, no file tree, no engine; everything but its
// read-outs, its dump and its owner's instructions (vault/opaque/Store.hpp) is refused with one typed refusal,
// `Refused` below (code "opaque_vault"), which every surface maps the same way:
//
//   ws      ERROR {code: "opaque_vault"} (the generic ops::Refused mapping, protocols/ws/core/Refusal.hpp)
//   CLI     exit 77 (EX_NOPERM) with "<command>: opaque_vault: ..." (protocols/shell/Router.cpp)
//   HTTP    403 {code: "opaque_vault"} (protocols/http/handler/Common.cpp errorFor)
//   FUSE    EPERM (fuse/Bridge.cpp errnoFrom); an opaque vault has no subtree to reach in the first place
//
// Where it is applied, so that no surface needs a line of its own:
//   - db::query::vault::Vault: an opaque vault is never loaded as a vault::model::Vault (getVault refuses it by id or
//     name, the listings leave it out, upsertVault never writes one), so nothing that enumerates vaults sees it:
//     storage engines, FUSE, sync, stats, key rotation sweeps, the S3 gateway's and the console's lists;
//   - storage::Manager: never builds an engine for one, and getEngine refuses its id (every content surface asks for
//     the engine first: file listing and reads, previews, search, ws fs.*, `vh fs`, the S3 gateway, shares);
//   - rbac::resolver::Vault::has: refuses before any shortcut (super admins included);
//   - the database backstop (migration 184): no fs_entry, trash, key, sync, s3, gateway bucket or share row, and the
//     kind never changes.
//
// The set of opaque vault ids is held in memory (one atomic load while there is none, as on every node today), so a
// check never waits on the database: loaded at startup before any engine serves (wireStorage), republished by
// Store::create, reset by tests with the other id-keyed state (tests/helpers/db_suite.hpp).
namespace vh::vault::opaque {

inline constexpr std::string_view kCode = "opaque_vault";
// The same refusal in each surface's own terms (the table above).
inline constexpr int kHttpStatus = 403;
inline constexpr int kCliExitCode = 77;    // EX_NOPERM
inline constexpr int kFuseErrno = EPERM;

// The one refusal. what() names the vault by id and the operation, never a name or a path.
struct Refused final : vh::ops::Refused {
    uint32_t vault_id{};
    Refused(uint32_t vaultId, std::string_view operation);
};

// The vault of the last Refused raised on this thread since the previous call (and forgets it). The CLI router clears
// it before a command and asks after one that failed: a handler that turned the refusal into its own message still
// exits with kCliExitCode.
[[nodiscard]] std::optional<uint32_t> takeRaisedOnThisThread() noexcept;

// Whether any opaque vault is hosted here (one atomic load).
[[nodiscard]] bool any() noexcept;
[[nodiscard]] bool isOpaque(uint32_t vaultId) noexcept;
// Throws Refused naming `operation` when `vaultId` is an opaque vault; returns otherwise.
void refuse(uint32_t vaultId, std::string_view operation);
[[noreturn]] void raise(uint32_t vaultId, std::string_view operation);

// Every opaque vault hosted here, by id.
[[nodiscard]] std::vector<uint32_t> vaults();

// ---- publication

// Reads opaque_vault and publishes it (startup). Throws when the database can't be read; what was published stays.
void reload();
// A vault became opaque here (Store::create, after its commit).
void published(uint32_t vaultId);
// An opaque vault was removed here (Store::remove, after its commit).
void retired(uint32_t vaultId);

// Tests: a fresh schema hosts none.
void resetForTesting() noexcept;

}
