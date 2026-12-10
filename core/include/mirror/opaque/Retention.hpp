#pragma once

#include "db/query/mirror/OpaqueLink.hpp"
#include "db/query/mirror/OpaqueRetention.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// How long a copy whose link has ended is kept (#554, migration 196; .claude/context/opaque-mirror.md "How long a copy
// is kept"). Product owner's decisions, 2026-12-09:
//
//   - The key owner may ask the server that holds a copy to keep it for N days after its link closes (off by default),
//     per linked server (the default for its copies there) and per copy (overriding it). The ask travels with the offer
//     (peer.opaque.offer's retain_days), whenever it changes (peer.opaque.retention's retain_days, sent by the offer
//     service) and with the end (peer.opaque.end's retain_days); the holder records it on the copy.
//   - The holding server has its own policy, per linked server and per copy (overriding it): (a) keep_removed, whether
//     it keeps a copy the owner asks it to remove (default off: the owner's --remove-copy removes at once; a
//     --keep-copy, an unlink or the holder's own close keep it, as before); (b) its own period in days (default none:
//     the owner's ask decides); (c) at_end: discard (the copy goes when the period ends) or hold (default: it stays
//     with no deadline, an orphan waiting for a claim, until someone removes it).
//   - The period is the longer of the owner's ask and the holder's own, none when neither is set; its clock starts when
//     the copy closes (opaque_vault.closed_at). A copy has a discard date only when it is closed, a period applies and
//     at_end is discard; otherwise it is held. Nothing deletes a copy implicitly: with every setting at its default,
//     nothing differs from before (no copy ever gets a date).
//   - Every pair states its boundary: the holder records the owner's ask and shows it; the owner records what the
//     holder reports it will do (peer.opaque.generations, .retention and .end answers: keep_removed, the period it
//     applies, at_end, and for a copy it kept at the end, the date) and shows it. Both only between servers whose hello
//     names peer::kFeatureOpaqueRetention.
//   - The sweeper (on the holder; start-up and every minute, from the offer service's tick) discards a closed copy past
//     its date: only an orphan (closed, no host row linked or pending, no claim in place and no claim over the link,
//     checked under the claims' lock), never a linked copy. Audited opaque.copy.discard with ids, the date and the
//     reason retention_expired; the copy's ended host rows are settled removed with that reason, nobody told (the link
//     is over). A claim of a copy with a date is unaffected until the date; a re-bound copy (--keep-copy) is open
//     again and has none.
namespace vh::mirror::opaque::retention {

using json = nlohmann::json;
using db::query::mirror::OpaqueLink;

inline constexpr std::string_view kDiscard = "discard";
inline constexpr std::string_view kHold = "hold";
inline constexpr std::string_view kExpired = "retention_expired";   // the reason a sweep discards a copy with
inline constexpr std::time_t kDay = 86400;

// A days setting: `inherit` (a copy: the linked server's setting; a linked server: the default), else `days` (nullopt:
// off for an ask, none for the holder's own period).
struct DaysChoice {
    bool inherit{false};
    std::optional<uint32_t> days{};
};
// What a person changes; an empty member is left as it is. keep_removed and at_end: an inner nullopt is inherit (a
// copy) or the default (a linked server: off, hold).
struct Change {
    std::optional<DaysChoice> ask{};                       // as key owner
    std::optional<std::optional<bool>> keep_removed{};     // as holder
    std::optional<DaysChoice> own_days{};                  // as holder
    std::optional<std::optional<std::string>> at_end{};    // as holder: discard | hold
    [[nodiscard]] bool empty() const noexcept { return !ask && !keep_removed && !own_days && !at_end; }
    [[nodiscard]] bool holderPart() const noexcept { return keep_removed || own_days || at_end; }
};
// "30" | "off" | "none" | "default" (inherit, when allowed); ops::Invalid otherwise (naming `what`).
[[nodiscard]] DaysChoice daysFrom(const std::string& text, const std::string& what, bool allowZero);
// "on" | "off" | "default"; "discard" | "hold" | "default".
[[nodiscard]] std::optional<bool> keepFrom(const std::string& text);
[[nodiscard]] std::optional<std::string> atEndFrom(const std::string& text);
// From a ws payload: ask_days (days, 0 or "off", "default"), keep_removed (a boolean or "default"), days (days, "none",
// "default"), at_end ("discard", "hold", "default"); absent members are left as they are. ops::Invalid otherwise.
[[nodiscard]] Change changeFrom(const json& payload);

// The policy that applies to a copy held here, and where each part comes from (copy | server | default).
struct Policy {
    uint32_t copy{};
    std::optional<uint32_t> peer_id{};
    std::optional<uint32_t> owner_ask{};
    bool keep_removed{false};
    std::string keep_removed_source{"default"};
    std::optional<uint32_t> own_days{};
    std::string own_days_source{"default"};
    std::string at_end{std::string(kHold)};
    std::string at_end_source{"default"};
    std::optional<uint32_t> days{};               // the period: the longer of owner_ask and own_days (nullopt: none)
    std::optional<std::time_t> closed_at{};
    std::optional<std::time_t> discard_at{};      // closed, a period, at_end discard: closed_at + days
    [[nodiscard]] bool held() const noexcept { return closed_at.has_value() && !discard_at.has_value(); }
};
// Pure: the policy from the copy's row and its linked server's settings.
[[nodiscard]] Policy resolve(const db::query::mirror::OpaqueCopyRetention& copy,
                             const db::query::mirror::OpaquePeerRetention& server);
// ops::NotFound when `copy` is not an opaque vault here.
[[nodiscard]] Policy policyOf(uint32_t copy);
// For a person: {owner_ask_days, keep_removed, own_days, at_end, days, sources {...}, closed_at, discard_at, held}.
[[nodiscard]] json policyJson(const Policy& policy);
// What the owner is told (the wire's report members): keep_removed, retain_days (absent: none), at_end.
[[nodiscard]] json reportOf(const Policy& policy);

// ---- the holder

// The owner's ask arrived for `copy` (0: off).
void askReceived(uint32_t copy, uint32_t days);
// Whether `copy` (an opaque vault here) is kept when its owner asks to remove it.
[[nodiscard]] bool keepsRemoved(uint32_t copy);

struct SweepResult {
    std::vector<uint32_t> discarded{};
    std::vector<uint32_t> waiting{};   // past their date but not discarded now (a claim, a dump, a link open again)
};
// Discards every closed copy whose date is at or before `now` (the rules above). Idempotent.
SweepResult sweep(std::time_t now);
// The offer service's tick: sweep() at most once a minute (and at the first tick after start-up).
void sweepIfDue();
// Tests: the next sweepIfDue() sweeps.
void resetSweepForTesting();

// ---- the key owner

// The ask in effect for a core row: its own (with the override), else its linked server's (nullopt: off).
[[nodiscard]] std::optional<uint32_t> askOf(const OpaqueLink& link);
// The same as the wire carries it (0: off).
[[nodiscard]] uint32_t wireAsk(const OpaqueLink& link);
// Whether the linked server's hello names peer::kFeatureOpaqueRetention.
[[nodiscard]] bool supported(uint32_t peerId);
// What a holder's answer reports (nullopt when it carries no report).
[[nodiscard]] std::optional<db::query::mirror::HolderReport> reportFrom(const json& data);
// The offer service's tick: each linked core row whose holder names the feature and was not told the ask in effect is
// sent peer.opaque.retention with retain_days; the answer's report is recorded (the report is refreshed besides by
// every delivery's peer.opaque.generations). A holder that is down or refuses is asked again on a later tick (30 s; an
// hour after not_found). With every setting at its default nothing is sent: the offer told the holder "off".
void tellAsks();
// Tests: forget the retry times.
void resetAsksForTesting();

// ---- settings (trusted: ops::opaque_mirrors authorizes)

// A linked server's settings here; `change` is applied to them (inherit = the default). Audited
// opaque.retention.server.
[[nodiscard]] db::query::mirror::OpaquePeerRetention setForServer(uint32_t peerId, const Change& change,
                                                                  std::optional<uint32_t> actorId,
                                                                  const std::string& actorName);
// One copy's: on a core row the ask (only `ask`; the holder is told by the offer service); on a host row the holder's
// overrides on its opaque vault (not `ask`). Audited opaque.retention.copy. Returns the row.
[[nodiscard]] OpaqueLink setForCopy(const OpaqueLink& link, const Change& change, std::optional<uint32_t> actorId,
                                    const std::string& actorName);
// {peer_id, ask_days, keep_removed, own_days, at_end, set_by, set_at}.
[[nodiscard]] json serverJson(const db::query::mirror::OpaquePeerRetention& settings);
// A row's retention for toJson: core {ask_days, ask_source, told, holder {...} | null, discard_at};
// host {owner_ask_days, policy (policyJson) | null}.
[[nodiscard]] json linkJson(const OpaqueLink& link);
// The same, pure: `serverAsk` is the linked server's ask (a core row without its own), `policy` the copy's (a host row).
[[nodiscard]] json linkJson(const OpaqueLink& link, std::optional<uint32_t> serverAsk,
                            const std::optional<Policy>& policy);

}
