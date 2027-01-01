#pragma once

#include "audit/Chain.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// The audit trail's tables (migration 117): audit_event (append-only hash chain), audit_head (signed heads),
// audit_checkpoint (where the retained chain starts after a purge). Only audit::Trail appends; ops::audit reads.
namespace vh::db::query::audit {

struct Tail {
    uint64_t seq{};
    vh::audit::Hash hash{};
};

struct Filter {
    std::optional<uint64_t> before_seq{};  // paging: events with seq < before_seq (newest first)
    std::optional<uint64_t> since_us{};
    std::optional<uint64_t> until_us{};
    std::optional<std::string> action_prefix{};  // "auth." matches auth.login.success, ...
    std::optional<uint32_t> actor_id{};
    std::optional<uint32_t> vault_id{};
    std::optional<std::string> outcome{};
    // One device or grant (ops::audit::forDevice / forGrant): events whose origin starts with one of these ("device
    // <id16>": what it did) OR whose details[details_key] is details_value (what was done to it). Empty: no filter.
    std::vector<std::string> origin_prefixes{};
    std::optional<std::string> details_key{};
    std::optional<std::string> details_value{};
    // Events of these actions that belong to a vault are left out unless it is one of seen_vaults. Empty: no filter.
    std::vector<std::string> vault_bound_actions{};
    std::vector<uint32_t> seen_vaults{};
};

class Trail {
public:
    // The newest event, else the newest checkpoint, else nullopt (an empty chain starts from genesis).
    [[nodiscard]] static std::optional<Tail> tail();
    // Appends records whose seq/prev_hash/hash are already computed, in one transaction.
    static void append(const std::vector<vh::audit::Record>& records);
    static void appendHead(const vh::audit::SignedHead& head);

    [[nodiscard]] static std::optional<vh::audit::SignedHead> lastHead();
    [[nodiscard]] static std::vector<vh::audit::SignedHead> heads();  // ascending
    [[nodiscard]] static std::optional<vh::audit::Checkpoint> checkpoint();

    // Ascending, seq > afterSeq (verification and export).
    [[nodiscard]] static std::vector<vh::audit::Record> range(uint64_t afterSeq, std::size_t limit);
    // Newest first (the viewer).
    [[nodiscard]] static std::vector<vh::audit::Record> list(const Filter& filter, std::size_t limit);
    // Successful events of these actions ("trash.server.set"; ending in a dot: all below it, "peer.policy."), newest first. Of
    // `seen` only its vaults count.
    [[nodiscard]] static std::vector<vh::audit::Record> ofActions(const std::vector<std::string>& actions, uint64_t sinceUs,
                                                                  uint64_t untilUs, std::size_t limit, const Filter& seen = {});
    [[nodiscard]] static uint64_t count();

    // Retention: vh_audit_purge_before(cutoff); returns the number of events removed.
    static uint64_t purgeBefore(uint64_t cutoffUs);
};

}
