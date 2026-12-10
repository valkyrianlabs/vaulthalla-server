#pragma once

#include "ops/Actor.hpp"
#include "vault/opaque/Model.hpp"
#include "vault/opaque/Store.hpp"

#include <cstdint>
#include <vector>

// What a person on the node that hosts an opaque vault may do with it (#553; .claude/context/opaque-vaults.md): read
// its read-outs and dump it. Nothing else: its contents are ciphertext this node has no usable keys for, and every
// other surface refuses it (vault/opaque/Gate.hpp). The key owner's instructions are not here: they come from whoever
// authenticated the owner (vault/opaque/Store.hpp). Callers: `vh vault opaque list | info | dump` and ws
// vault.opaque.list | get (no ws dump: the archive leaves this host only through the CLI's transfer frames).
//
// Who: this node's super admins, or an admin whose role holds "Dump opaque vaults" (admin.mirror.dump_opaque, #554,
// migration 197), an authorizing account (Denied otherwise). Only on this node: there is no ws dump and nothing over a
// link reaches it. The dump also refuses an agent (`vh mcp`): what leaves the vault is a person's decision. Audited:
// opaque.vault.dump, finished or abandoned.
namespace vh::ops::opaque_vaults {

[[nodiscard]] std::vector<vh::vault::opaque::Readout> list(const Actor& actor);
// NotFound when `vaultId` is not an opaque vault hosted here.
[[nodiscard]] vh::vault::opaque::Readout get(const Actor& actor, uint32_t vaultId);
// The whole vault as ciphertext, streamed into `sink` (Store::dump): nothing is written on this host.
vh::vault::opaque::DumpResult dump(const Actor& actor, uint32_t vaultId, const vh::vault::opaque::DumpSink& sink);

}
