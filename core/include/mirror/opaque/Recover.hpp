#pragma once

#include "crypto/SecretKey.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "db/Fwd.hpp"
#include "mirror/opaque/Replay.hpp"
#include "peer/Peer.hpp"

#include <vl/vaultfmt/manifest/Content.hpp>
#include <vl/vaultfmt/manifest/Store.hpp>
#include <vl/vaultfmt/vhf1/Format.hpp>

#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// Recovering a vault from its opaque copy (#554 slice F; .claude/context/opaque-mirror.md "Recovery"). The copy holds
// flat ciphertext objects (VHF1 files as at rest, manifest segments, KEV1 recovery envelopes) and encrypted manifest
// generations; this is the side that reads them back with the vault's recovery material, from any of three sources
// behind one interface:
//
//   the link   an accepted copy this server still holds a core row for (`peer.opaque.objects|generations` through the
//              wire's choke point, the bytes over the object lane's GET); the host serves only the pinned key owner,
//              so this works while this server is still that owner (the vault lost, the server not)
//   a dump     the archive `vh vault opaque dump` made on the hosting node (vault/opaque/Store.hpp), carried by hand;
//              streamed into staging (never whole in memory), it needs no trust change on the host
//   held       a kept copy this server holds itself (its link ended: closed), read straight from the local store: the
//              claim (heldSource, "Claiming a kept copy" below); the copy's rows go in the restored vault's transaction
//
// Everything is staged under the backing root (Staging) and authenticated before anything is written: the generation's
// root by the manifest's own rules (vault::recover::plan over CopyStore, an ObjectStore that shows the chosen
// generation as a bucket's root, its segments and the copy's recovery envelopes), every content object by its BLAKE2b
// hash and by VHF1 authentication against the manifest's vault, file uid, generation, key version and size. Only then
// is the staged tree renamed into place and the vault's rows written (ops::vault_recover); a failure or an interruption
// leaves no vault (a leftover staging directory is swept by the next recovery). No new cryptography, format or key
// handling: the keys come from the recovery envelopes and the customer's kit exactly as for an encrypted bucket.
namespace vh::mirror::opaque::recover {

using ObjectId = vh::crypto::id::ObjectUid;

// The typed refusals (ops::Refused codes) a recovery from a copy adds to the bucket recovery's.
inline constexpr std::string_view kNotLinked = "opaque_not_linked";                     // no accepted core row
inline constexpr std::string_view kLinkDown = "peer_link_down";
inline constexpr std::string_view kNotSupported = "opaque_not_supported";               // hello lacks opaque_copy
inline constexpr std::string_view kCopyEmpty = "opaque_copy_empty";                     // no generation held
inline constexpr std::string_view kGenerationNotHeld = "opaque_generation_not_held";    // not retained there
inline constexpr std::string_view kGenerationIncomplete = "opaque_generation_incomplete";  // content missing
inline constexpr std::string_view kManifestDamaged = "opaque_manifest_damaged";         // root or segments unusable
inline constexpr std::string_view kObjectDamaged = "opaque_object_damaged";             // bytes that don't authenticate
inline constexpr std::string_view kDumpMalformed = "opaque_dump_malformed";             // not a whole, readable dump
inline constexpr std::string_view kSourceUnreachable = "host_unreachable";              // the link broke off
inline constexpr std::string_view kSourceBusy = "host_busy";
inline constexpr std::string_view kNoSpace = "opaque_recover_no_space";
inline constexpr std::string_view kRecoveryRunning = "opaque_recovery_running";         // one at a time
inline constexpr std::string_view kCopyInUse = "opaque_copy_in_use";                    // held copy still linked
// The reason a claimed copy's host rows are settled with (state removed).
inline constexpr std::string_view kClaimed = "claimed";

// How many missing files a refusal names (their count is always given).
inline constexpr std::size_t kMissingNamed = 20;
// A dump's index is read into memory: at most this long (about 1.5 million objects).
inline constexpr uint64_t kMaxDumpIndexBytes = 256ull << 20;

struct ObjectFacts {
    uint64_t size{};
    std::string hash{};   // BLAKE2b-256 of the ciphertext, lower-case hex
};

// What a copy holds, as facts only (the host can't say more).
struct Held {
    std::vector<replay::HostGeneration> generations{};   // oldest first; the last is the head
    std::map<ObjectId, ObjectFacts> objects{};
    std::set<ObjectId> damaged{};                         // a dump's members marked or found damaged (not usable)
    std::set<uint64_t> damaged_generations{};
};

// A directory under the backing root (`.opaque-recover-<random>`) holding what a recovery downloaded (`objects/<id>`,
// `manifests/<generation>`) and the new vault's backing tree as it is built (`tree/`); removed with this object. One
// recovery from a copy at a time in this process (kRecoveryRunning); creating one sweeps what an interrupted one left.
class Staging {
public:
    [[nodiscard]] static std::unique_ptr<Staging> create();
    ~Staging();
    Staging(const Staging&) = delete;
    Staging& operator=(const Staging&) = delete;

    [[nodiscard]] const std::filesystem::path& root() const { return root_; }
    [[nodiscard]] std::filesystem::path objectPath(const ObjectId& id) const;
    [[nodiscard]] std::filesystem::path manifestPath(uint64_t generation) const;
    [[nodiscard]] std::filesystem::path tree() const { return root_ / "tree"; }
    // Bytes free where the staging (and so the vault) lives.
    [[nodiscard]] uint64_t available() const;

private:
    Staging(std::filesystem::path root, std::unique_lock<std::mutex> lock);
    std::filesystem::path root_;
    std::unique_lock<std::mutex> lock_;
};

// One copy, read through either source.
class Source {
public:
    virtual ~Source() = default;
    [[nodiscard]] virtual std::string_view kind() const = 0;   // link | dump | held | orphan
    [[nodiscard]] virtual ObjectId vaultUid() const = 0;
    [[nodiscard]] virtual const Held& held() = 0;
    // What this server recorded as committed on the copy (the link's publish row; nothing for a dump).
    [[nodiscard]] virtual replay::Recorded recorded() const { return {}; }
    // The newest generation this server recorded as sent incomplete there (opaque_link_publish.incomplete_through).
    [[nodiscard]] virtual std::optional<uint64_t> incompleteThrough() const { return std::nullopt; }
    // The hash of a generation this server's opaque chain still keeps (the vault's chain, while it exists).
    [[nodiscard]] virtual replay::KeptHash kept() const { return {}; }
    // The link's uid (link source only).
    [[nodiscard]] virtual std::optional<std::string> linkUid() const { return std::nullopt; }
    // The opaque vault this server holds the copy as (held source only).
    [[nodiscard]] virtual std::optional<uint32_t> heldVaultId() const { return std::nullopt; }
    // The orphaned copy another server holds, read under a verified claim (orphan source only).
    struct OrphanRef {
        uint32_t peer_id{};
        std::string peer_name{};
        uint32_t copy{};
        std::string claim{};   // the claim's uid there (a re-bind presents it again: Rebind.hpp)
    };
    [[nodiscard]] virtual std::optional<OrphanRef> orphan() const { return std::nullopt; }
    // Whether staging an object takes no space of its own (the held source links the held files): no free-space check.
    [[nodiscard]] virtual bool stagesInPlace() const { return false; }
    [[nodiscard]] virtual Staging& staging() = 0;
    // Makes staging().objectPath(id) / manifestPath(generation) hold those bytes, checked against held() (size and
    // hash) as they arrive: a download over the link (resumed when it breaks off), nothing for a dump (staged when it
    // was read). ops::Refused: kObjectDamaged / kManifestDamaged for other bytes, kGenerationIncomplete for an object
    // the copy no longer holds, kSourceUnreachable / kSourceBusy for the transport.
    virtual void stageObject(const ObjectId& id) = 0;
    virtual void stageGeneration(uint64_t generation) = 0;
};

// The link source: the core row `linkRef` names (its uid, or its id), accepted (`linked`), its peer linked and up, its
// hello naming opaque_copy. ops::Refused (kNotLinked, kLinkDown, kNotSupported) or ops::NotFound otherwise. Reads the
// host's listings once (held()).
[[nodiscard]] std::unique_ptr<Source> linkSource(const std::string& linkRef, std::unique_ptr<Staging> staging);

// The orphan source (#554, Orphans.hpp): an orphaned copy `holder` holds as opaque vault `copy`, claimed there with
// `tokens` (ClaimToken.hpp, hex; derived under the vault uids `derivedFor`) and read under that claim like the link
// source (the wire's objects and generations, the lane's GET), resumed and checked the same way. The holder's refusals
// are relayed (orphans::kRefused, kCoolingDown, kUnverifiable, kBeingClaimed, kNotShared; ops::NotFound for a copy that
// is not an orphan there); a vault uid it names that the tokens were not derived for is refused. No record of the
// copy exists here: freshness unverified, as for a dump. The claim is ended there when the source goes.
[[nodiscard]] std::unique_ptr<Source> orphanSource(const vh::peer::Record& holder, uint32_t copy,
                                                   const std::vector<std::string>& tokens,
                                                   const std::vector<ObjectId>& derivedFor,
                                                   std::unique_ptr<Staging> staging);

// The dump source: archive bytes fed in order, each member written into staging as it goes by (never the whole archive
// in memory), its hash computed on the way; finish() reads the index (which comes last), checks every member against
// it and returns the source. ops::Refused(kDumpMalformed) for anything that is not a whole dump this reader knows: a
// member outside the one top directory or of another type, a bad header, a truncated archive.
class DumpReader {
public:
    explicit DumpReader(std::unique_ptr<Staging> staging);
    ~DumpReader();
    DumpReader(const DumpReader&) = delete;
    DumpReader& operator=(const DumpReader&) = delete;

    void write(std::span<const uint8_t> bytes);
    [[nodiscard]] std::unique_ptr<Source> finish();
    [[nodiscard]] uint64_t received() const;

private:
    struct State;
    std::unique_ptr<State> state_;
};

// Which generation: `requested`, else the head. Checks the copy's chain against what this server recorded there first
// (replay::check: kRolledBack / kDiverged), then that the copy holds it. ops::Refused (kCopyEmpty, kGenerationNotHeld,
// the replay reasons).
[[nodiscard]] uint64_t choose(Source& source, const std::optional<uint64_t>& requested);

// The ObjectStore vault::recover::plan reads: the chosen generation's root as `.vaulthalla/root`, its segments as
// `.vaulthalla/seg/<sid>`, and the copy's recovery envelopes as `.vaulthalla/key/<kid>` (every held object small
// enough to be one, staged and kept when its bytes are a KEV1 envelope under its own content address). Content objects
// are addressed by generation here, not by file uid, so `o/` lists nothing: the recovery checks them against the
// manifest itself (missing(), prepare()). No provider versions; writes refused.
class CopyStore final : public vl::vaultfmt::manifest::ObjectStore {
public:
    CopyStore(Source& source, uint64_t generation) : source_(source), generation_(generation) {}

    [[nodiscard]] std::optional<vl::vaultfmt::manifest::StoredObject> get(
        const std::string& key, const std::optional<std::string>& versionId) override;
    [[nodiscard]] std::optional<std::vector<uint8_t>> getRange(const std::string& key, uint64_t offset,
                                                              uint64_t length) override;
    std::string putIfAbsent(const std::string& key, const std::vector<uint8_t>& bytes) override;
    std::string putIfMatch(const std::string& key, const std::vector<uint8_t>& bytes, const std::string& etag) override;
    [[nodiscard]] std::vector<vl::vaultfmt::manifest::ListedObject> list(const std::string& prefix) override;
    [[nodiscard]] std::vector<vl::vaultfmt::manifest::StoredVersion> versions(const std::string&) override {
        return {};
    }
    [[nodiscard]] std::vector<vl::vaultfmt::manifest::StoredVersion> versionsUnder(const std::string&) override {
        return {};
    }
    void remove(const std::string& key) override;
    [[nodiscard]] vl::vaultfmt::manifest::WriteCapability mode() const override {
        return vl::vaultfmt::manifest::WriteCapability::Conditional;
    }

    // A transport failure must never become a smaller tree. The manifest's loader propagates a failed read (vl-vaultfmt
    // 4b35b29's ObjectStore contract: no fallback reads a throw as "nothing there"), and the plan's root probe does too;
    // this keeps the first failure and rethrows it after a plan all the same, in case any reader on the way swallowed it.
    void rethrowIfFailed() const;

private:
    std::optional<std::vector<uint8_t>> objectBytes(const ObjectId& id);
    template <class F>
    auto guarded(F&& f) -> decltype(f());
    Source& source_;
    uint64_t generation_;
    std::optional<std::vector<ObjectId>> envelopes_{};
    std::exception_ptr failed_{};
};

// The manifest a plan loaded, checked as a whole: authentic, the chosen generation's own (its epoch is the
// generation number), every segment present and matching its pin. ops::Refused(kManifestDamaged) otherwise.
void verifyManifest(CopyStore& store, const ObjectId& vaultUid, const vl::vaultfmt::vhf1::KeyLookup& keys,
                    uint64_t generation);

// A file of the manifest: its path, and the object that holds its content (nullopt: empty, no object).
struct ContentFile {
    std::string uid;
    std::string path;
    uint64_t plaintext_size{};
    std::optional<ObjectId> object{};
    std::optional<std::string> generation_b64{};
    uint32_t key_version{};
};
[[nodiscard]] std::vector<ContentFile> contentFiles(const vl::vaultfmt::manifest::Content& content,
                                                    const std::set<std::string>& skip);

// The files whose content the copy does not hold (or holds damaged), before anything is downloaded.
struct Missing {
    uint64_t count{};
    uint64_t damaged{};
    std::vector<std::string> paths{};   // the first kMissingNamed
    std::vector<std::string> uids{};    // every one (entry uids)
};
[[nodiscard]] Missing missing(Source& source, const std::vector<ContentFile>& files);

// The new vault's backing tree, built in staging: every directory under its alias, every file's content object staged,
// authenticated (VHF1 against the manifest) and moved to its place, every empty file created, every symlink made.
struct Prepared {
    std::map<std::string, std::string> aliases{};   // entry uid -> base32_alias (db::query::vault::RecoverInput)
    uint64_t files{}, empty_files{}, dirs{}, symlinks{};
    uint64_t bytes{};                                // ciphertext bytes placed
    uint64_t plaintext_bytes{};
};
// `keys`: the key of a version (canonical or salvage), nullptr when none is held (its files must be in `skip`).
using KeyOf = std::function<crypto::SecretKeyPtr(uint32_t keyVersion)>;
[[nodiscard]] Prepared prepare(Source& source, const vl::vaultfmt::manifest::Content& content,
                               const std::string& rootUid, const std::set<std::string>& skip, const KeyOf& keys);

// Renames the staged tree to <backing root>/<mountPoint> (one rename: the vault's files appear at once), and back out.
void place(Staging& staging, const std::string& mountPoint);
void unplace(const std::string& mountPoint);

// Tests: called before each lane request of a link source (a hook that cuts the link mid-recovery).
void setBeforeLaneRequestForTesting(std::function<void()> hook);

// ---- Claiming a kept copy (#554): the held source and the swap
//
// A copy this server holds, closed because its link ended (the owner ended it with keep, or the servers were unlinked),
// restored in place as a vault of this server by a super admin who has its recovery material. Everything up to the
// rename is slice F's recovery unchanged (plan, staging, every object authenticated, a generation the copy lacks
// content for refused, a dry run writing nothing). The swap (ops::vault_recover) keeps one rule: the copy's ciphertext
// is never deleted before the restored vault is committed, and a claim that fails or is interrupted anywhere leaves the
// copy exactly as it was (retry, dump or remove it):
//
//   1. vault::opaque::ClaimTurn: dumps, removal and owner writes refused (kBusy) for the claim's duration
//   2. staging: every object and generation hard-linked from the held files (copied where the filesystem can't link),
//      size and BLAKE2b checked against the store's record; the tree built in staging (links moved, never the held
//      files)
//   3. ClaimMarker::write: `.opaque-claim-<random>` in the backing root names the copy's directory and the new vault
//   4. place: the tree renamed to the new vault's backing directory (the copy's directory untouched)
//   5. one transaction (db::query::vault::Recover::apply): claimRows (the copy's row lock, claimable again, its ended
//      host rows settled `removed` with reason kClaimed, its rows removed) then the restored vault's rows; commit
//   6. after the commit: vault::opaque::claimed (gate, audit), then ClaimMarker::settle removes the copy's backing
//      directory and the marker
//
// A failure before 5 commits takes the placed tree back out (settle, rolled back) and leaves the copy's rows and
// directory as they were. A crash between 3 and the end of 6 leaves the marker: sweepClaims (at start-up, and before
// every recovery's staging) settles it from the database: the new vault's row committed -> the copy's directory goes;
// not committed -> the placed tree goes, the copy stays.

// The held source: the opaque vault `opaqueVaultId` read through the store's read-outs (objects(), generations(),
// record()) and its held files (vault::opaque::objectPath/manifestPath), as the dump reads them; no lane, no dump.
// Files missing or of another size than recorded are damaged (not usable). Nothing records what the copy held last:
// freshness unverified, as for a dump. ops::NotFound when it is not an opaque vault here.
[[nodiscard]] std::unique_ptr<Source> heldSource(uint32_t opaqueVaultId, std::unique_ptr<Staging> staging);

// A held copy may be claimed when its link has ended: the vault is closed and no host row of it is still linked or
// pending. ops::Refused(kCopyInUse) names what ends it; ops::NotFound when it is not an opaque vault here.
void requireClaimable(uint32_t opaqueVaultId);

// Step 5's first half, in the restored vault's transaction (RecoverInput::in_transaction).
struct ClaimedRows {
    uint64_t objects{}, generations{}, bytes{};
    std::vector<uint32_t> links{};   // host rows settled
};
[[nodiscard]] ClaimedRows claimRows(pqxx::transaction_base& txn, uint32_t opaqueVaultId,
                                    std::optional<uint32_t> decidedBy);

class ClaimMarker {
public:
    // Written and made durable before the tree is placed (step 3).
    [[nodiscard]] static std::unique_ptr<ClaimMarker> write(uint32_t copyVaultId, const std::string& copyAlias,
                                                           uint32_t vaultId, const std::string& mountPoint);
    enum class Outcome { Committed, RolledBack };
    // Decides from the database whether the claim committed (the new vault's row exists) and cleans up: the copy's
    // backing directory (committed) or the placed tree (rolled back), each only while no vault row names it; then the
    // marker. Throws, the marker kept, when the database can't say or a directory can't be removed.
    Outcome settle();
    [[nodiscard]] const std::filesystem::path& path() const { return path_; }

private:
    friend std::size_t sweepClaims();
    explicit ClaimMarker(std::filesystem::path path) : path_(std::move(path)) {}
    std::filesystem::path path_;
};
// Settles every marker an interrupted claim left; never throws (what it can't settle stays for the next sweep).
// Returns how many it settled.
std::size_t sweepClaims();

// Tests: called at each failure point of a claim ("after_staging", "after_rename", "database" (inside the
// transaction, every row written), "after_commit"); a throw there is the failure.
void setClaimFaultForTesting(std::function<void(std::string_view point)> hook);
void claimFault(std::string_view point);

}
