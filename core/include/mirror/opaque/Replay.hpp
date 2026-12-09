#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Replay and rollback detection for an opaque copy (#554 slice F; .claude/context/opaque-mirror.md "Replay detection").
// The key-owning core records, per link, the generation the hosting server holds as its head and that generation's hash
// (opaque_link_publish.head_generation / head_hash, migration 189). Before every publish, on link-up and before a
// recovery over the link, the host's retained chain (peer.opaque.generations: generation, BLAKE2b hash, parent hash) is
// compared with that record and with the hashes of the generations this core still keeps:
//
//   the host holds no generation, or a head older than the recorded one     rolled back  (kRolledBack)
//   another hash at the recorded generation, or at one this core keeps      diverged     (kDiverged)
//   a retained generation whose parent hash is not its predecessor's hash,
//   a gap, or generations out of order                                      diverged
//
// Pure (no database, no link): the publisher and the recovery pass what they read. The host can't forge a generation
// (each is sealed under the vault's keys and names its own number), so what this catches is a copy serving an older
// state than the one this core committed there, or another chain.
namespace vh::mirror::opaque::replay {

inline constexpr std::string_view kRolledBack = "host_chain_rolled_back";
inline constexpr std::string_view kDiverged = "host_chain_diverged";   // the publisher's own name for it (slice E)

struct HostGeneration {
    uint64_t generation{};
    std::string hash{};
    std::optional<std::string> parent_hash{};
};

// What this core recorded as committed on the copy (nothing for a copy it never published to, or after total loss).
struct Recorded {
    std::optional<uint64_t> generation{};
    std::optional<std::string> hash{};
};

struct Verdict {
    std::string reason{};   // kRolledBack | kDiverged
    std::string detail{};   // a sentence for the status: generation numbers only
};

// The hash of a generation this core still keeps (its opaque chain), or nullopt (not kept, or no chain any more).
using KeptHash = std::function<std::optional<std::string>(uint64_t generation)>;

// `host` oldest first, as the host lists it. nullopt: nothing contradicts the record.
[[nodiscard]] std::optional<Verdict> check(const Recorded& recorded, const std::vector<HostGeneration>& host,
                                           const KeptHash& kept = {});

}
