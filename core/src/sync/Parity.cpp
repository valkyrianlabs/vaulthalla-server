#include "sync/Parity.hpp"

#include "db/encoding/u8.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Remote.hpp"
#include "sync/model/Baseline.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/RemoteFill.hpp"
#include "vault/model/Vault.hpp"

#include <algorithm>
#include <map>
#include <mutex>
#include <unordered_map>
#include <utility>

namespace vh::sync::parity {

namespace {

using FilePtr = std::shared_ptr<fs::model::File>;
using Index = db::query::sync::RemoteObjectIndex;

std::string indexKey(const std::filesystem::path& path) {
    auto key = db::encoding::to_utf8_string(path.lexically_normal().u8string());
    key.erase(0, std::min(key.find_first_not_of('/'), key.size()));
    return key;
}

struct Kept {
    std::mutex computing;
    std::shared_ptr<const Table> table;
    std::chrono::steady_clock::time_point until{};
};
std::mutex keptMutex;
std::map<vault::model::RemoteRef, std::shared_ptr<Kept>>& keptTables() {
    static std::map<vault::model::RemoteRef, std::shared_ptr<Kept>> tables;
    return tables;
}

}

const char* toString(const Proof proof) noexcept {
    switch (proof) {
    case Proof::Listed: return "listed";
    case Proof::Checksum: return "checksum";
    case Proof::Records: return "records";
    }
    return "records";
}

const char* toString(const Missing why) noexcept {
    switch (why) {
    case Missing::Waiting: return "waiting";
    case Missing::Conflict: return "conflict";
    case Missing::Incoming: return "incoming";
    case Missing::NotSent: return "not_sent";
    case Missing::InUse: return "in_use";
    case Missing::Archived: return "archived";
    case Missing::Unavailable: return "unavailable";
    case Missing::Lost: return "lost";
    }
    return "waiting";
}

std::string generationOf(const fs::model::File& file) {
    return !file.encryption_iv.empty() ? file.encryption_iv : file.content_hash.value_or("");
}

Table survey(const storage::CloudEngine& engine, const storage::Remote& remote) {
    using Elsewhere = storage::CloudEngine::Elsewhere;
    const auto ref = remote.ref();
    const bool several = engine.remotes().size() > 1;
    const bool opaque = engine.opaqueLayout();
    const auto policy = engine.remote_policy();

    std::vector<FilePtr> files;
    for (auto& f : db::query::fs::File::listFilesInDir(engine.vault->id))
        if (f && !vh::fs::isUploadStagingName(f->name) && (!opaque || f->object_uid)) files.push_back(std::move(f));
    std::unordered_map<std::string, FilePtr> rows;
    for (auto& r : Index::listFiles(ref))
        if (r) rows.emplace(indexKey(r->path), r);
    const auto baselines = db::query::sync::Conflict::baselines(ref);
    const auto conflicts = db::query::sync::Conflict::openForVault(engine.vault->id);
    const auto listed = Index::listed(ref);

    Table out{.rows = {}, .listed_at = listed.at, .computed_at = std::time(nullptr)};
    out.rows.reserve(files.size());
    const auto baselineOf = [&](const uint32_t id) -> const model::Baseline* {
        const auto it = baselines.find(id);
        return it == baselines.end() ? nullptr : &it->second;
    };
    const auto rowIn = [&](const std::string& key) {
        const auto it = rows.find(indexKey(key));
        return it == rows.end() ? nullptr : it->second;
    };
    const auto sourceLookup = vault::remotes::indexReadOnce();

    for (const auto& f : files) {
        const auto key = engine.objectKeyOf(*f);
        const auto indexed = rowIn(key);
        const auto* base = baselineOf(f->id);
        auto& row = out.rows.emplace_back(Row{
            .file_id = f->id,
            .parent_id = f->parent_id ? std::make_optional(static_cast<uint32_t>(*f->parent_id)) : std::nullopt,
            .path = db::encoding::to_utf8_string(vh::fs::model::makeAbsolute(f->path).u8string()),
            .generation = generationOf(*f),
            .bytes = f->size_bytes});

        // The planner's own test of "nothing to transfer" (Planner::build).
        const bool sameHash = indexed && f->content_hash && indexed->content_hash && *f->content_hash == *indexed->content_hash;
        const bool agreed = indexed && base && !conflicts.contains(f->id) &&
                            model::classify(*f, *indexed, base) == model::Divergence::InSync;
        if (indexed && (opaque ? model::holdsGeneration(*f, *indexed, base) : sameHash || agreed)) {
            row.held = listed.keys.contains(indexKey(key)) ? Proof::Listed
                       : indexed->remote_verified          ? Proof::Checksum
                                                           : Proof::Records;
            continue;
        }

        if (vault::remotes::neverSealedYet(*f)) {
            row.missing = Missing::InUse;
        } else if (!several && conflicts.contains(f->id)) {
            row.missing = Missing::Conflict;
        } else if (!engine.onDisk(f)) {
            switch (engine.elsewhere(*f, several ? &remote : nullptr, sourceLookup, false).first) {
            case Elsewhere::Readable: row.missing = several ? Missing::Waiting : Missing::Incoming; break;
            case Elsewhere::Archived: row.missing = Missing::Archived; break;
            case Elsewhere::HeldBack: row.missing = Missing::Unavailable; break;
            case Elsewhere::Nowhere: row.missing = Missing::Lost; break;
            }
        } else if (!several && policy && policy->serverDecides()) {
            // A mirror that waits for somebody (Planner, planOneWay): it leaves alone what isn't its own in the bucket.
            using Hold = model::RemotePolicy::MirrorHold;
            if (policy->mirror_hold == Hold::Both ||
                (policy->mirror_hold == Hold::Bucket && indexed && (!base || model::remoteChangedSince(*indexed, *base))))
                row.missing = Missing::NotSent;
        } else if (!several && indexed && base && model::classify(*f, *indexed, base) == model::Divergence::RemoteOnly) {
            row.missing = Missing::Incoming;
        }
    }
    std::ranges::sort(out.rows, {}, &Row::path);
    return out;
}

std::shared_ptr<const Table> recent(const storage::CloudEngine& engine, const storage::Remote& remote) {
    using Clock = std::chrono::steady_clock;
    std::shared_ptr<Kept> kept;
    {
        std::scoped_lock lock(keptMutex);
        auto& slot = keptTables()[remote.ref()];
        if (!slot) slot = std::make_shared<Kept>();
        kept = slot;
    }
    // One survey at a time for a bucket; whoever waited for it takes its answer.
    std::scoped_lock lock(kept->computing);
    const auto from = Clock::now();
    if (kept->table && from < kept->until) return kept->table;
    kept->table = std::make_shared<const Table>(survey(engine, remote));
    const auto now = Clock::now();
    kept->until = now + std::max<Clock::duration>(std::chrono::seconds(5), 20 * (now - from));
    return kept->table;
}

void expire(const vault::model::RemoteRef remote) {
    std::scoped_lock lock(keptMutex);
    keptTables().erase(remote);
}

}
