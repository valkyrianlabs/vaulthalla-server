#pragma once

#include "db/query/sync/Event.hpp"
#include "ops/Actor.hpp"
#include "storage/Fwd.hpp"
#include "sync/Parity.hpp"
#include "sync/Progress.hpp"
#include "vault/Fwd.hpp"

#include <chrono>
#include <cstdint>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Live sync progress and parity for people (design/sync/progress.md): ws sync.progress.* and sync.parity.*.
//
// Who: whoever may view the vault (admin View on it, its owner, or the vault's stats) and whoever may browse it (filesystem
// List on its root). The first see totals over the whole vault, as in its stats; for the others every number is over the
// files they can Lookup, a failure is said without the provider's words (they name the bucket and its account), and nothing
// tells of a file they can't see: no other file's failure, no "one large file is left". File names are Lookup's for
// everybody: a file someone may not see is never named, only counted in the totals of those who see those. A vault behind
// an identity check (auth/identity/Gate.hpp) names nothing to a sign-in that isn't verified for it right now, and showing
// progress is no use of the vault: it never keeps a verified sign-in alive.
namespace vh::ops::sync_status {

inline constexpr std::size_t kMaxActive = 64;
inline constexpr std::size_t kMaxFailed = 50;
inline constexpr std::size_t kNextFiles = 3;
inline constexpr uint64_t kDefaultLimit = 100;
inline constexpr uint64_t kMaxLimit = 500;

// ---- what is answered (contract models SyncVaultProgress, SyncRemoteProgress, SyncPass, SyncVaultParity, SyncRemoteParity,
// SyncMissingPage) ----------------------------------------------------------------------------------------------------------

struct VaultHead {
    uint32_t vault_id{};
    std::string vault_name;
    bool whole_vault{};
    bool names_hidden{};
};
struct RemoteHead {
    uint32_t remote_id{};
    std::string name;
    std::optional<std::string> provider, storage_tier, bucket;
    std::string state, access;
};
// When the next round starts: "scheduled" at due_at, "after_running" after_seconds after the running one ends, "starting"
// (waiting for a free place), or "none" (paused, or sync is off).
struct NextRound {
    std::string state{"none"};
    std::optional<std::time_t> due_at{};
    std::optional<int64_t> after_seconds{};
};
struct RemoteProgress {
    RemoteHead remote;
    nlohmann::json running, last;   // passJson(), or null
    NextRound next;
};
struct RemoteParity {
    RemoteHead remote;
    sync::progress::Tally all, held;
    sync::progress::Tally listed, checksum, records;   // held, by sync::parity::Proof
    std::vector<std::pair<std::string, sync::progress::Tally>> missing;   // by reason
    std::optional<std::time_t> listed_at, last_success_at;
    std::time_t surveyed_at{};
    // For who sees the whole vault: the files may be anybody's.
    std::optional<db::query::sync::Event::BucketChanges> bucket_changes;
};
struct MissingFile {
    uint32_t file_id{};
    std::string path;
    uint64_t bytes{}, bytes_done{};
    std::string reason;
    std::optional<std::string> error;
};
struct MissingPage {
    uint32_t vault_id{}, remote_id{};
    bool names_hidden{};
    uint64_t offset{}, total{};
    std::vector<MissingFile> files;
};
// `sees` says which of the pass's files the person may know about; `whole`: the totals are over all of them all the same.
[[nodiscard]] nlohmann::json passJson(const sync::progress::Snapshot& pass, const std::vector<bool>& sees, bool whole);
// What someone who doesn't see the whole vault reads in place of a provider's error.
inline constexpr std::string_view kPlainError = "It could not be transferred.";
[[nodiscard]] nlohmann::json toJson(const VaultHead& vault, const std::vector<RemoteProgress>& remotes);
[[nodiscard]] nlohmann::json toJson(const VaultHead& vault, const std::vector<RemoteParity>& remotes);
[[nodiscard]] nlohmann::json toJson(const MissingPage& page);

// One person looking at one vault. Kept by a subscription, so that what they may see isn't asked again for every file each
// second; asked again after kTrustVisibility.
class Viewer {
public:
    static constexpr std::chrono::seconds kTrustVisibility{30};

    // Whether file names may go to the caller's sign-in now (auth::identity::pushesTo); asked for every answer.
    using Names = std::function<bool(const vault::model::Vault&)>;
    // None when the person may not follow the vault, or it is no cloud vault (nothing of it syncs).
    [[nodiscard]] static std::optional<Viewer> of(const Actor& actor, uint32_t vaultId, Names names);

    [[nodiscard]] uint32_t vaultId() const noexcept;
    // The same person's access to the same vault: what was found out for this one holds for the other.
    [[nodiscard]] bool sameAccess(const Viewer& other) const noexcept {
        return actor_ == other.actor_ && whole_ == other.whole_ && vaultId() == other.vaultId();
    }

    [[nodiscard]] nlohmann::json progress();   // SyncVaultProgress
    // Changes whenever progress() would say something else, but for the passing of time.
    [[nodiscard]] uint64_t revision();
    [[nodiscard]] nlohmann::json parity() const;
    struct Page {
        std::optional<uint32_t> remote_id;
        uint64_t offset{};
        uint64_t limit{kDefaultLimit};
    };
    [[nodiscard]] nlohmann::json missing(const Page& page) const;

private:
    Viewer(Actor actor, std::shared_ptr<storage::CloudEngine> engine, bool whole, Names names);
    void useCurrentEngine();   // a vault whose settings were saved has a new one, with its identity check
    [[nodiscard]] bool namesHidden() const;
    [[nodiscard]] VaultHead head(bool hidden) const;
    [[nodiscard]] RemoteHead headOf(const storage::Remote& remote) const;
    using Plan = std::shared_ptr<const std::vector<sync::progress::Planned>>;
    const std::vector<bool>& visible(const Plan& plan);
    [[nodiscard]] nlohmann::json shownPass(const sync::progress::Snapshot& pass, bool hidden);

    struct Seen {
        std::vector<bool> files;
        std::chrono::steady_clock::time_point until;
    };
    Actor actor_;
    std::shared_ptr<storage::CloudEngine> engine_;
    bool whole_{};
    Names names_;
    std::map<Plan, Seen> seen_;
};

// At the start, before anything syncs: a bucket's newest run that was cancelled, as the last pass of it, so that who watched it when the
// server stopped is told how far it got.
void restoreCutShort();

// The cloud vaults the person may follow, by id.
[[nodiscard]] std::vector<uint32_t> followable(const Actor& actor);

// Refused (Denied, Invalid) where Viewer::of answers none. One vault, or every one the person may follow.
[[nodiscard]] nlohmann::json progress(const Actor& actor, std::optional<uint32_t> vaultId, const Viewer::Names& names);
[[nodiscard]] nlohmann::json parity(const Actor& actor, uint32_t vaultId, const Viewer::Names& names);
[[nodiscard]] nlohmann::json missing(const Actor& actor, uint32_t vaultId, const Viewer::Page& page, const Viewer::Names& names);

}
