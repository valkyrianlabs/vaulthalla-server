#pragma once

#include "db/query/mirror/MirrorRetention.hpp"
#include "db/query/mirror/Start.hpp"
#include "mirror/opaque/Retention.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// How long an orphaned keyed mirror is kept (#554, migration 198; .claude/context/architecture.md "Keyed mirror
// retention"). The keyed half of the retention brief; opaque copies have their own (mirror/opaque/Retention.hpp) and both
// follow mirror/RetentionRule.hpp. Product owner's decisions, 2026-12-09:
//
//   - The core may ask the server that holds a vault's mirror to keep it N days once it is orphaned (off by default), per
//     linked server (the default for its mirrors there) and per mirror (overriding it). The ask travels with the offer
//     (peer.mirror.offer's retain_days), whenever it changes (peer.mirror.grant's retain_days: the grant is re-sent when
//     it or the ask differs) and with the end (peer.mirror.cancel's retain_days, the ask as it stood when the mirror was
//     cancelled here); the mirror node records it on the offer and then on its mirror row.
//   - The mirror node has its own policy, per linked server and per mirror (overriding it): (a) keep_removed, whether it
//     keeps a mirror its core asks to remove (peer.keep_vaults per linked server, vh mirror keep-removed, as before; off
//     by default); (b) its own period in days (default none: the core's ask decides); (c) at_end: discard (the copy goes
//     when the period ends) or hold (default: it stays orphaned with no deadline, as today).
//   - The period is the longer of the core's ask and the node's own, none when neither is set; its clock starts when the
//     copy is orphaned (mirror_vault.orphaned_at, set by MirrorVaults::orphan on every path: the core's cancel, an
//     unlink, the vault's purge with its copy left, the other server detaching while taking the core role). A copy has a
//     discard date only when it is orphaned, a period applies and at_end is discard; otherwise it is held. Nothing
//     deletes a copy implicitly: with every setting at its default nothing differs from before (no copy ever gets a
//     date). Taking a copy over stays the operator's vh mirror detach (it needs an owner and a re-key is recommended):
//     never automated here.
//   - Each side sees what the other asked and will do: the mirror node records the core's ask and shows it with its own
//     policy and the date or "held"; the core records what the node reports (the answers to peer.mirror.offer, .grant
//     and .cancel: keep_removed, the days it applies, at_end, and at the cancel the date or none: held) and shows it.
//     Both only between servers whose hello names peer::kFeatureMirrorRetention.
//   - The sweeper (on the mirror node; the start service's tick, start-up and at most once a minute) removes an orphaned
//     copy past its date through removeOrphaned's path (start::removeOrphanedIf: stepMutex, still orphaned, still due),
//     never a mirror that is not orphaned and never while a relink, a detach, a "detach a copy" job, a start or a planned
//     switch of it is open. Audited mirror.copy.discard with ids, the dates and the reason retention_expired.
namespace vh::mirror::retention {

using json = nlohmann::json;
using db::query::mirror::HolderReport;
using db::query::mirror::MirrorCopyRetention;
using db::query::mirror::MirrorPeerRetention;
// The same flags and the same parsing as opaque copies' (--ask, --keep-removed, --days, --at-end).
using Change = vh::mirror::opaque::retention::Change;
using DaysChoice = vh::mirror::opaque::retention::DaysChoice;
using vh::mirror::opaque::retention::atEndFrom;
using vh::mirror::opaque::retention::changeFrom;
using vh::mirror::opaque::retention::daysFrom;
using vh::mirror::opaque::retention::keepFrom;

inline constexpr std::string_view kExpired = "retention_expired";   // the reason a sweep discards a copy with

// The policy that applies to a mirror held here, and where each part comes from (mirror | server | default).
struct Policy {
    uint32_t vault{};                              // 0: a mirror not created yet (the policy an offer is told)
    uint32_t peer_id{};
    std::optional<uint32_t> core_ask{};
    bool keep_removed{false};
    std::string keep_removed_source{"default"};
    std::optional<uint32_t> own_days{};
    std::string own_days_source{"default"};
    std::string at_end{"hold"};
    std::string at_end_source{"default"};
    std::optional<uint32_t> days{};                // the longer of core_ask and own_days (nullopt: none)
    std::optional<std::time_t> orphaned_at{};
    std::optional<std::time_t> discard_at{};       // orphaned, a period, at_end discard: orphaned_at + days
    [[nodiscard]] bool held() const noexcept { return orphaned_at.has_value() && !discard_at.has_value(); }
};
// Pure: the policy from the mirror's row and its linked server's settings.
[[nodiscard]] Policy resolve(const MirrorCopyRetention& copy, const MirrorPeerRetention& server);
// Pure: the policy a mirror from that server would get, before it exists (what the offer's answer reports).
[[nodiscard]] Policy resolveForServer(std::optional<uint32_t> coreAsk, const MirrorPeerRetention& server);
// nullopt when `vaultId` is not held here as another server's mirror.
[[nodiscard]] std::optional<Policy> policyOf(uint32_t vaultId);
// For a person: {vault_id, core_ask_days, keep_removed, own_days, at_end, days, sources {...}, orphaned_at, discard_at,
// held}.
[[nodiscard]] json policyJson(const Policy& policy);
// What the core is told (the wire's report members): keep_removed, retain_days (absent: none), at_end.
[[nodiscard]] json reportOf(const Policy& policy);

// ---- the mirror node

// A message's retain_days (0..36500; 0 is off): nullopt when absent, ops::Invalid when malformed.
[[nodiscard]] std::optional<uint32_t> askFrom(const json& payload);
// The core's ask arrived for the mirror held as `vaultId` (0: off).
void askReceived(uint32_t vaultId, uint32_t days);
// Whether a removal the core of `vaultId` (linked server `peerId`) asks for keeps the copy instead: the mirror's own
// keep_removed, else peer.keep_vaults.
[[nodiscard]] bool keepsRemoved(uint32_t vaultId, uint32_t peerId);
// The answer's report members to add for linked server `peerId` (nothing for a server without the feature): the policy of
// `vaultId` when held here, else the linked server's with `coreAsk`; `withDate` (the cancel's answer) adds discard_at
// when the kept copy has one.
void addReport(json& answer, uint32_t peerId, std::optional<uint32_t> vaultId, std::optional<uint32_t> coreAsk,
               bool withDate = false);

struct SweepResult {
    std::vector<uint32_t> discarded{};
    std::vector<uint32_t> waiting{};   // past their date but not removed now (busy, or changed meanwhile)
};
// Removes every orphaned copy whose date is at or before `now` (the rules above). Idempotent.
SweepResult sweep(std::time_t now);
// The start service's tick: sweep() at most once a minute (and at the first tick after start-up).
void sweepIfDue();
// Tests: the next sweepIfDue() sweeps.
void resetSweepForTesting();

// ---- the core

// The ask in effect for the mirror of `vaultId` with linked server `peerId`: its core row's own (with the override),
// else the linked server's (nullopt: off).
[[nodiscard]] std::optional<uint32_t> askOf(uint32_t vaultId, uint32_t peerId);
// The same as the wire carries it (0: off).
[[nodiscard]] uint32_t wireAsk(uint32_t vaultId, uint32_t peerId);
// Whether the linked server's hello names peer::kFeatureMirrorRetention on the connection up now.
[[nodiscard]] bool supported(uint32_t peerId);
// Tests: answers supported() instead of the link (empty: the link's hellos again).
void setSupportedForTesting(std::function<bool(uint32_t peerId)> supports);
// What a mirror node's answer reports (nullopt when it carries none); the same members and checks as opaque copies'.
[[nodiscard]] std::optional<HolderReport> reportFrom(const json& data);

// ---- settings (trusted: ops::mirrors authorizes)

// A linked server's settings here; `change` applied (inherit = the default). Audited mirror.retention.server.
[[nodiscard]] MirrorPeerRetention setForServer(uint32_t peerId, const Change& change, std::optional<uint32_t> actorId,
                                               const std::string& actorName);
// One mirror's: on its core only the ask (only `ask`; the mirror node is told with the next grant); on the node that holds
// it only its own overrides (not `ask`). ops::Invalid for the other side's part, or for an ask before the mirror has
// begun (no core row yet: the linked server's ask applies until then); ops::NotFound when the vault is not mirrored
// here. Audited mirror.retention.mirror.
void setForMirror(uint32_t vaultId, const Change& change, std::optional<uint32_t> actorId, const std::string& actorName);
// {peer_id, ask_days, keep_removed, own_days, at_end, set_by, set_at}.
[[nodiscard]] json serverJson(const MirrorPeerRetention& settings);

// The `retain` member of a mirrored vault as mirror.get and mirror.list show it (null when there is nothing to show):
// core {side core, ask_days, ask_source, told, holder | null, discard_at, held}; mirror node {side mirror,
// core_ask_days, policy, discard_at, held}. `role` and `latestOffer` as ops::mirrors::Mirrored has them.
[[nodiscard]] json mirroredJson(uint32_t vaultId, const std::string& role,
                                const std::optional<db::query::mirror::Offer>& latestOffer);
// Pure parts of it: the core's view (`told` null for a node without the feature) and the node's.
struct CoreView {
    std::optional<uint32_t> ask{};
    std::string source{"default"};                 // mirror | server | default
    std::optional<bool> told{};
    std::optional<HolderReport> holder{};
    std::optional<std::time_t> reported_at{};
    std::optional<std::time_t> discard_at{};
    bool held{false};
};
[[nodiscard]] json coreJson(const CoreView& view);
[[nodiscard]] json copyJson(const Policy& policy);

}
