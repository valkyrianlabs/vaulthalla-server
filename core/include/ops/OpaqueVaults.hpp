#pragma once

#include "ops/Actor.hpp"
#include "vault/opaque/Model.hpp"
#include "vault/opaque/Store.hpp"

#include <cstdint>
#include <filesystem>
#include <vector>

// What a person on the node that hosts an opaque vault may do with it (#553; .claude/context/opaque-vaults.md): read
// its read-outs and dump it. Nothing else: its contents are ciphertext this node has no keys for, and every other
// surface refuses it (vault/opaque/Gate.hpp). The key owner's instructions are not here: they come from whoever
// authenticated the owner (vault/opaque/Store.hpp). No ws or CLI command calls these yet.
//
// Who: this node's super admins, an authorizing account (Denied otherwise). The dump also refuses an agent (`vh mcp`):
// what leaves the vault is a person's decision. Audited: opaque.vault.dump.
namespace vh::ops::opaque_vaults {

[[nodiscard]] std::vector<vh::vault::opaque::Readout> list(const Actor& actor);
// NotFound when `vaultId` is not an opaque vault hosted here.
[[nodiscard]] vh::vault::opaque::Readout get(const Actor& actor, uint32_t vaultId);
// The whole vault as ciphertext into `dir` on this host (absolute, absent or empty): Store::dump.
vh::vault::opaque::DumpResult dump(const Actor& actor, uint32_t vaultId, const std::filesystem::path& dir);

}
