#pragma once

#include "ops/Error.hpp"
#include "sync/Fwd.hpp"
#include "vault/Fwd.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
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

// Whether a vault with several remotes may sync that way: a mirror that lets the bucket win deletes local files a bucket
// lacks, and a new one lacks them all.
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
