#pragma once

#include "db/query/mirror/OpaqueLink.hpp"

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// How long an orphaned keyed mirror is kept, the database side (#554, migration 198; mirror/retention/Retention.hpp
// decides, this stores). Per linked server: mirror_peer_retention, with peer.keep_vaults (migration 163) as its
// keep-removed switch. Per mirror: columns of the vault's mirror_vault row (the core's ask on a core row; the mirror
// node's overrides, the core's ask as received and orphaned_at on a mirror or orphaned row) and of mirror_offer (what
// the offer and the cancel carried, and what the mirror node answered to them). Trusted primitives: callers authorize.
// Nothing here is a name, a path or key material.
namespace vh::db::query::mirror {

// A linked server's settings here (defaults when nothing was set: no ask, removals followed, no own period, hold).
struct MirrorPeerRetention {
    uint32_t peer_id{};
    std::optional<uint32_t> ask_days{};   // as core: asked of that server for its mirrors (nullopt: off)
    bool keep_removed{false};             // as mirror node: peer.keep_vaults
    bool keep_removed_set{false};         // someone set keep_vaults (its source is the server, not the default)
    std::optional<uint32_t> own_days{};   // as mirror node: this server's own period (nullopt: none)
    std::string at_end{"hold"};           // as mirror node: discard | hold
    bool set{false};                      // a mirror_peer_retention row exists
    std::optional<uint32_t> set_by{};
    std::optional<std::time_t> set_at{};
};

// A vault held here as another server's mirror (role mirror or orphaned), as its retention needs it.
struct MirrorCopyRetention {
    uint32_t vault_id{};
    uint32_t peer_id{};
    std::string role{};                           // mirror | orphaned
    std::optional<uint32_t> core_ask{};           // the core's ask as last received (nullopt: off)
    std::optional<bool> keep_removed{};           // this mirror's overrides (nullopt / no override: the server's)
    bool own_days_override{false};
    std::optional<uint32_t> own_days{};
    std::optional<std::string> at_end{};
    std::optional<std::time_t> orphaned_at{};     // set while orphaned: the retention clock
};

// The core's side of one mirror (its core row).
struct MirrorCoreAsk {
    uint32_t vault_id{};
    uint32_t peer_id{};
    std::optional<uint32_t> ask_days{};           // with ask_override: this mirror's own ask (nullopt: off)
    bool ask_override{false};
    std::optional<uint32_t> ask_told{};           // the ask the mirror node last acknowledged (0: off)
    std::optional<HolderReport> holder{};         // what it last reported (nullopt: nothing yet)
    std::optional<std::time_t> holder_reported_at{};
};

// What an offer row carries for retention (core: sent and answered; mirror: received).
struct MirrorOfferRetention {
    std::optional<uint32_t> retain_days{};
    std::optional<HolderReport> holder{};         // core: the mirror node's answer to the offer or the cancel
    std::optional<std::time_t> holder_reported_at{};
    std::optional<std::time_t> copy_discard_at{};
};

class MirrorRetention {
public:
    // ---- per linked server
    [[nodiscard]] static MirrorPeerRetention peer(uint32_t peerId);
    // Writes the row (upsert: ask_days, own_days, at_end, `setBy`, now) and, when it differs, peer.keep_vaults.
    static void setPeer(const MirrorPeerRetention& settings, std::optional<uint32_t> setBy);

    // ---- the mirror node: a vault held here as another server's mirror
    // nullopt when `vaultId` has no mirror or orphaned row here.
    [[nodiscard]] static std::optional<MirrorCopyRetention> copy(uint32_t vaultId);
    // The overrides (the whole set, as given). ops::NotFound without a mirror or orphaned row.
    static void setCopy(const MirrorCopyRetention& overrides);
    // The core's ask as received (nullopt or 0: off). False without a mirror or orphaned row.
    static bool setCoreAsk(uint32_t vaultId, std::optional<uint32_t> days);
    // Every orphaned row, oldest orphaned first: what the sweeper looks at.
    [[nodiscard]] static std::vector<uint32_t> orphanedCopies();
    // What stops the sweeper from removing the copy now: an open relink, a running "detach a copy" job, an open start
    // of its uid, an open planned switch (a word for the log), or nullopt.
    [[nodiscard]] static std::optional<std::string> busy(uint32_t vaultId);

    // ---- the core: one mirror's core row
    // nullopt when `vaultId` has no core row here.
    [[nodiscard]] static std::optional<MirrorCoreAsk> core(uint32_t vaultId);
    // This mirror's own ask (`override` false: the linked server's). False without a core row.
    static bool setAsk(uint32_t vaultId, std::optional<uint32_t> days, bool override);
    // The mirror node acknowledged `told` (0: off); its report recorded when given.
    static void recordTold(uint32_t vaultId, uint32_t told, const std::optional<HolderReport>& report);

    // ---- offers (mirror_offer)
    [[nodiscard]] static MirrorOfferRetention offer(uint32_t offerId);
    // The ask an offer carries or carried (core: sent; mirror: received; nullopt: none sent).
    static void setOfferAsk(uint32_t offerId, std::optional<uint32_t> days);
    // Core: the mirror node's answer to the offer or the cancel (`discardAt` only for a copy it kept with a date).
    static void recordOfferReport(uint32_t offerId, const HolderReport& report);
};

}
