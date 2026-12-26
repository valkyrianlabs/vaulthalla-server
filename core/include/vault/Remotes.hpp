#pragma once

#include "ops/Error.hpp"
#include "storage/Fwd.hpp"
#include "sync/Fwd.hpp"
#include "vault/Fwd.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

// Vaults with several buckets (design/storage/several-buckets.md): the one refusal of everything that works with one
// bucket only, and what a vault must be before it may get another.
namespace vh::vault::remotes {

inline constexpr std::string_view kSeveralCode = "several_remotes_unsupported";
inline constexpr std::size_t kMaxRemotes = 4;

// "vault 7 has several remotes: <what> works with one bucket only." `what` is a noun phrase ("key rotation").
struct Several final : ops::Refused {
    Several(uint32_t vaultId, std::string_view what);
};

// Throws Several when `count` (a vault's remotes) is more than one.
void requireAtMostOne(uint32_t vaultId, std::size_t count, std::string_view what = "this operation");
// Throws Several for a vault with several remotes. A local vault, and one with a single bucket, pass.
void requireSingle(const model::Vault& vault, std::string_view what);
void requireSingle(uint32_t vaultId, std::string_view what);   // as the database has it

// For what only shows one bucket, or keeps working without its one-bucket part.
[[nodiscard]] bool several(uint32_t vaultId);

// Which of a vault's remotes a request means: nothing, an id, or what a person typed (a name, else an id, else a bucket).
using Selector = std::variant<std::monostate, uint32_t, std::string>;

// The one rule every command follows. Named: that remote, else ops::Refused "remote_not_found". Not named: the vault's
// only one, and with several ops::Refused "remote_required", which lists their names; so does a bucket name two remotes
// share. ops::Invalid for a vault without any.
[[nodiscard]] const model::VaultRemote& resolve(const model::S3Vault& vault, const Selector& which);
// The same on a loaded engine.
[[nodiscard]] const storage::Remote& resolve(const storage::CloudEngine& engine, const Selector& which);
// For storage tiers (§4): not named, the only remote whose provider has any; with several of those "remote_required".
[[nodiscard]] const storage::Remote& resolveForTiers(const storage::CloudEngine& engine, const Selector& which);
// ops::Refused "remote_required" for a request that can't name one of the vault's remotes. `hint` says what does.
[[noreturn]] void refuseUnnamed(const model::S3Vault& vault, std::string_view hint);

// Whether a vault that syncs that way may have several remotes: not a mirror that waits for somebody (RemotePolicy::MirrorHold).
// The pass of one of several buckets replaces whatever isn't this server's.
[[nodiscard]] bool policyAllowsSeveral(const sync::model::Policy& policy);

// Why a vault can't get another remote now: a stable code and a sentence.
struct Blocker {
    std::string code;
    std::string text;
};

// Every reason of the vault's own; empty: it may get another. The other direction of requireSingle: what is refused with
// several remotes is in the way of the second one.
[[nodiscard]] std::vector<Blocker> addBlockers(uint32_t vaultId);
// addBlockers, and that no vault uses the bucket yet, through this key or another one (upstream::BucketIdentity) and
// that it isn't protected. Throws ops::Refused with the first reason. Whether the bucket is empty and takes the vault's
// manifest is asked there, by whoever adds it.
void requireAddable(uint32_t vaultId, const model::APIKey& key, const std::string& bucket);

}
