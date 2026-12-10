#pragma once

#include "crypto/id/ObjectUid.hpp"
#include "db/Fwd.hpp"
#include "db/query/mirror/OpaqueChain.hpp"
#include "db/query/mirror/OpaqueLink.hpp"
#include "peer/Peer.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Keeping the holder as the claimant's opaque copy (#554, `vh vault recover --from-orphan ... --keep-copy`;
// .claude/context/opaque-mirror.md "Keeping the copy"). After a claim over the link restored a vault onto this server
// (the claimant), the claimant presents the claim token a second time in the same claim and asks the holder to re-bind
// the orphan to it as its new key owner; the copy is then this server's opaque copy, published to as any other, its
// chain continuing from the head the claimant authenticated during the recovery, so no upload starts again.
//
// The order, and what each failure point leaves (tested with injected faults, setFaultForTesting):
//
//   claimant 1. preconditions, before anything is written: the holder's hello names peer::kFeatureOpaqueKeepCopy, no
//               open opaque row (or unsettled re-bind) of the vault with that server here, the recovery restores the
//               copy's head, and it is no salvage (a salvage mints a fresh key version and re-seals under it: the held
//               objects are not the new chain's). Typed refusals; nothing written, the orphan as it was.
//            2. ONE transaction: the restored vault's rows, its opaque chain seeded with the head generation (its sealed
//               root, segments and the objects it names, from what the recovery authenticated), and the intent
//               (opaque_rebind, migration 194). Fault "database": rolled back with the vault; nothing here, the orphan
//               as it was (the claim ends with the recovery).
//            3. fault "before_rebind". The intent is committed; the holder knows nothing: orphan as it was. Settled below.
//   holder   4. `peer.opaque.rebind {claim, link_uid, tokens, key_fingerprint, retention}`: under one mutex, the claim
//               live and this server's, the tokens matching the verifier again (a wrong one charges the budgets), the
//               fingerprint one of the caller's pinned attestation keys, the link uid never answered `unknown`
//               (fenced); then ONE transaction: the copy still closed and with no open host row (row locks), the owner
//               set to the caller's node id and fingerprint, the copy opened, its retention set, its `ended` host rows
//               settled `removed` (reason `rebound`, copy kept) and a host row `linked` for the caller. Fault
//               "holder_database": rolled back, the orphan as it was, the claimant told no. After the commit the claim
//               ends there (the copy is the claimant's now). Fault "holder_after_commit": committed, the answer lost.
//   claimant 5. on `linked`: fault "after_rebind", then ONE transaction: the intent becomes the core row `linked` and
//               its publish record (head and head hash = the generation it verified, retention as told, not
//               reconciled: the first delivery reconciles with the holder's listing). Fault "complete": rolled back,
//               the intent stays.
//            6. any failure of 4's request (a refusal, no answer, a lost answer): `peer.opaque.rebind.state {link_uid}`,
//               under the holder's same mutex: the holder's host row for that uid and caller (taken: settle as 5) or
//               `unknown`, and from then on the holder refuses that uid (fenced): the intent and its seeded chain are
//               removed, the vault stays a local vault here. When even that can't be asked, the intent stays.
//   both     7. an intent left by 3, 5 or 6 is settled by Offers::tick (settle()) once the holder's link is up, by 6's
//               question; a holder unlinked meanwhile settles it as not taken (the holder closes a linked copy of an
//               unlinked server itself, Teardown.hpp endUnlinked). The holder has nothing half-done of its own: its
//               step is one transaction, and the fence makes `unknown` final.
//
// The copy is never bound to nobody (the holder's owner, open state and host row change in one transaction) nor to two
// owners (the old link's host row is settled in that same transaction, and the claimant links only on the holder's
// word). The token is presented, never logged, audited or stored, and cleansed after use.
namespace vh::mirror::opaque::rebind {

using json = nlohmann::json;
using ObjectId = vh::crypto::id::ObjectUid;

// Typed refusals (ops::Refused codes).
inline constexpr std::string_view kSalvage = "opaque_keep_copy_salvage";     // the recovery re-keys: can't keep
inline constexpr std::string_view kNotHead = "opaque_keep_copy_not_head";    // --generation other than the head
inline constexpr std::string_view kAbandoned = "opaque_rebind_abandoned";    // (holder) that link uid was answered unknown
// The holder's settled row reason for the old link's host row.
inline constexpr std::string_view kRebound = "rebound";

// What the claimant seeds its chain with: the copy's head generation, as the recovery authenticated it.
using SeedObject = db::query::mirror::SeedObject;
struct Seed {
    uint64_t generation{};
    std::vector<uint8_t> root;                // the sealed root
    std::string hash{};                       // BLAKE2b of it (the holder's)
    std::optional<std::string> parent_hash{};
    std::vector<SeedObject> objects;
};

// The intent (opaque_rebind): link uid, holder, the restored vault, the copy's number there, the head it verified.
using Intent = db::query::mirror::OpaqueRebind;

// Step 2, inside the restored vault's transaction: the chain seeded and the intent recorded.
void record(pqxx::transaction_base& txn, const Intent& intent, const Seed& seed);

struct Outcome {
    std::string state{};                  // linked | pending | not_kept
    std::optional<uint32_t> link_id{};    // the core row, once linked
    std::string link_uid{};
    std::optional<std::string> reason{};  // why not (yet): a code
    std::optional<std::string> detail{};
};
// Steps 3 to 6 for the intent of `linkUid`: asks `holder` with the claim's uid and the tokens, settles what the answer
// allows. Never throws for the holder's answer (the outcome says it).
[[nodiscard]] Outcome finish(const vh::peer::Record& holder, const std::string& linkUid, const std::string& claim,
                             const std::vector<std::string>& tokens, const std::string& keyFingerprint);

// Step 7: every unsettled intent whose holder can be asked (Offers::tick), but those a recovery in this process is still
// finishing (InFlight). Returns how many were settled.
std::size_t settle();

// Held by the recovery from before its transaction commits the intent until finish() returned: settle() leaves that
// intent alone meanwhile (it would ask the holder before the re-bind was even sent, and the holder's `unknown` is final).
// A process that stops drops it, and settle() then takes the intent as it finds it.
class InFlight {
public:
    explicit InFlight(std::string linkUid);
    ~InFlight();
    InFlight(const InFlight&) = delete;
    InFlight& operator=(const InFlight&) = delete;

private:
    std::string linkUid_;
};

// ---- the holder (a linked server's session; Wire.hpp's allowlist)

[[nodiscard]] json rebindReceived(const vh::peer::Record& from, const json& payload);
[[nodiscard]] json rebindStateReceived(const vh::peer::Record& from, const json& payload);

// Tests: called at each failure point ("database", "before_rebind", "after_rebind", "complete", "holder_database",
// "holder_after_commit"); a throw there is the failure.
void setFaultForTesting(std::function<void(std::string_view point)> hook);
void fault(std::string_view point);
void resetForTesting();   // the holder's fences forgotten

}
