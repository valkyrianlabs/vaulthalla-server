#pragma once

#include "ops/Actor.hpp"
#include "ops/FsRestore.hpp"
#include "storage/s3/provider/StorageTier.hpp"
#include "vault/Remotes.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>

// Storage tiers by directory (migration 202, storage::Remote::contentTierAt): new content under a directory takes
// the tier of its nearest ancestor that has one, else the vault's. `vh fs tier` is the one caller.
//
// Who: show needs Lookup on the path. set and clear also need what changing the vault's own tier needs (the admin's
// vault Edit permission, on a vault this server doesn't hold as another's copy); apply with `send` needs that and the
// vault's sync Trigger permission, as it spends money on the vault's bucket. Audited fs.tier.set, fs.tier.clear and
// fs.tier.apply. Works for both storage layouts: under opaque_v1 the directories are this server's own rows.
namespace vh::ops::fs::tier {

// What one apply rewrites at most, and how long it goes on: run it again for the rest.
inline constexpr std::size_t kMaxRewritesPerCall = 1000;
inline constexpr unsigned int kMaxApplySeconds = 300;

struct View {
    std::filesystem::path path{};
    bool folder{true};
    std::optional<storage::s3::provider::StorageTier> tier{};   // nullopt: the provider's default
    std::optional<std::filesystem::path> from{};                // the directory whose setting it is; nullopt: the vault's
    std::optional<std::string> problem{};                       // the setting names a tier the provider doesn't offer
    // A file: its object's class as the index has it (nullopt: no object yet), and whether the tier asks for another.
    std::optional<std::string> object_class{};
    bool differs{false};
    struct Below {
        std::filesystem::path path{};
        std::string tier{};
    };
    std::vector<Below> below{};                                 // a folder: those under it with a tier of their own
    std::optional<std::string> remote{};                        // of a vault with several: whose tier this is
};

// Throw ops::Error types: NotFound, Denied, Invalid (a vault without a bucket, a file, a tier the provider doesn't
// offer), ReadOnly (a held copy). A directory has a tier per remote: `remote` names it, by default the only one whose
// provider has tiers (vault::remotes::resolveForTiers, and its refusals).
[[nodiscard]] View show(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path,
                        const vault::remotes::Selector& remote = {});
View set(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path, const std::string& tier,
         const vault::remotes::Selector& remote = {});
View clear(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path,
           const vault::remotes::Selector& remote = {});

struct ApplyReport {
    uint64_t files{};                              // files at the path
    uint64_t matching{};                           // already in the class of their tier
    uint64_t not_uploaded{};                       // no object yet: their upload takes the tier
    RestoreGroup archived{};                       // can't be copied before a restore (vh fs restore)
    RestoreGroup too_large{};                      // above what one CopyObject takes
    std::map<std::string, RestoreGroup> rewrite;   // to rewrite, by the class they get
    // Of those, the ones in a class with a minimum storage duration, by class: replacing them sooner is billed.
    struct Early {
        RestoreGroup group{};
        unsigned int days{};
    };
    std::map<std::string, Early> early;
    bool keeps_versions{false};                    // the bucket keeps (and bills) the objects a rewrite replaces
    std::vector<storage::s3::provider::StorageTier> tiers{};   // the provider's
    std::optional<std::string> remote{};           // of a vault with several: which bucket

    // Filled when `send`:
    RestoreGroup rewritten{};
    uint64_t failed{};
    std::vector<std::string> failures;             // the first few, one line each
    std::optional<std::string> stopped;            // why it stopped before the end
    uint64_t left{};                               // files to rewrite that this call didn't reach

    [[nodiscard]] RestoreGroup toRewrite() const;
};

// Rewrites the objects of the file at `path`, or of every file under it, whose class isn't their tier's: one metered
// CopyObject onto itself each, under the vault's S3 request budget and price budget, holding the vault's sync pass.
// Without `send` it only reports, from the index. What was rewritten is recorded object by object, so stopping it
// loses nothing and the next run goes on. Also throws Conflict (the bucket is out of reach, a sync pass is running)
// and Refused "price_budget".
[[nodiscard]] ApplyReport apply(const Actor& actor, uint32_t vaultId, const std::filesystem::path& path, bool send,
                                const vault::remotes::Selector& remote = {});

}
