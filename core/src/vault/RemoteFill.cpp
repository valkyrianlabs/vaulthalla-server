#include "vault/RemoteFill.hpp"

#include "db/query/fs/File.hpp"
#include "db/query/sync/Conflict.hpp"
#include "db/query/sync/Event.hpp"
#include "db/query/sync/Manifest.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/sync/TrashPurge.hpp"
#include "db/query/vault/Key.hpp"
#include "db/query/vault/RecoveryGrants.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "fs/model/file/Trashed.hpp"
#include "fuse/WorkingCopies.hpp"
#include "log/Registry.hpp"
#include "recovery/Store.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/Remote.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/ETagProof.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/BucketProof.hpp"
#include "vault/Content.hpp"
#include "vault/model/S3Vault.hpp"

#include <vl/vaultfmt/ObjectKeys.hpp>

#include <fmt/format.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace vh::vault::remotes {

namespace {

using Index = db::query::sync::RemoteObjectIndex;
using FilePtr = std::shared_ptr<fs::model::File>;
using Rows = std::unordered_map<std::string, FilePtr>;

std::string keyOf(const fs::model::File& row) {
    auto key = row.path.string();
    if (key.starts_with('/')) key.erase(0, 1);
    return key;
}

Rows rowsOf(const model::RemoteRef remote) {
    Rows out;
    for (auto& row : Index::listFiles(remote))
        if (row) out.emplace(keyOf(*row), row);
    return out;
}

FilePtr rowIn(const Rows& rows, const std::string& key) {
    const auto it = rows.find(key);
    return it == rows.end() ? nullptr : it->second;
}

uint64_t sealedSize(const fs::model::File& f) {
    return f.encryption_iv.empty() ? content::newSealedSize(f.size_bytes) : content::sealedSizeOf(f.size_bytes, f.encryption_iv);
}

// The live files with their row in the bucket's index, and what it lacks.
struct Survey {
    std::vector<FilePtr> files;
    std::vector<std::pair<FilePtr, FilePtr>> held;
    std::vector<Lacking> lacking;
};
Survey survey(const storage::CloudEngine& engine, const storage::Remote* remote) {
    Survey out;
    for (auto& f : db::query::fs::File::listFilesInDir(engine.vault->id))
        if (f && f->object_uid && !vh::fs::isUploadStagingName(f->name)) out.files.push_back(std::move(f));
    const auto rows = remote ? rowsOf(remote->ref()) : Rows{};
    const auto baselines = remote ? db::query::sync::Conflict::baselines(remote->ref())
                                  : std::unordered_map<uint32_t, sync::model::Baseline>{};
    std::unordered_map<const fs::model::File*, FilePtr> byAddress;
    for (const auto& f : out.files) byAddress.emplace(f.get(), f);
    out.lacking = lackingIn(engine, remote, {
        .files = out.files,
        .indexed = [&](const std::string& key) { return rowIn(rows, key); },
        .baseline = [&](const uint32_t id) -> const sync::model::Baseline* {
            const auto it = baselines.find(id);
            return it == baselines.end() ? nullptr : &it->second;
        },
        .held = [&](const fs::model::File& f, const fs::model::File&) {
            out.held.emplace_back(byAddress.at(&f), rowIn(rows, engine.objectKeyOf(f)));
        },
        .ask = false
    });
    return out;
}

}

bool neverSealedYet(const fs::model::File& file) {
    return file.size_bytes == 0 && file.encryption_iv.empty() && file.inode &&
           fuse::WorkingCopies::instance().isOpen(*file.inode);
}

storage::CloudEngine::IndexLookup indexReadOnce() {
    return [rows = std::make_shared<std::unordered_map<uint32_t, Rows>>()](const storage::Remote& remote,
                                                                           const std::string& key) {
        auto [it, unread] = rows->try_emplace(remote.ref().id);
        if (unread) it->second = rowsOf(remote.ref());
        return rowIn(it->second, key);
    };
}

std::vector<Lacking> lackingIn(const storage::CloudEngine& engine, const storage::Remote* remote,
                               const LackingQuery& query) {
    const auto indexed = indexReadOnce();
    std::vector<Lacking> out;
    for (const auto& f : query.files) {
        if (!f || vh::fs::isUploadStagingName(f->name) || neverSealedYet(*f)) continue;
        auto row = query.indexed(engine.objectKeyOf(*f));
        if (row && sync::model::holdsGeneration(*f, *row, query.baseline(f->id))) {
            if (query.held) query.held(*f, *row);
            continue;
        }
        Lacking lacking{.file = f, .indexed = std::move(row), .on_disk = engine.onDisk(f)};
        if (!lacking.on_disk) std::tie(lacking.elsewhere, lacking.from) = engine.elsewhere(*f, remote, indexed, query.ask);
        out.push_back(std::move(lacking));
    }
    return out;
}

std::filesystem::path stagingDir(const model::RemoteRef remote) {
    return recovery::store::root().parent_path() / ".vh-relay" / fmt::format("{}-{}", remote.vault_id, remote.id);
}

FillStatus fillStatus(const storage::CloudEngine& engine, const storage::Remote& remote) {
    using Elsewhere = storage::CloudEngine::Elsewhere;
    FillStatus out;
    const auto now = survey(engine, &remote);
    for (const auto& f : now.files) {
        ++out.files;
        out.bytes += sealedSize(*f);
    }
    for (const auto& l : now.lacking) {
        if (l.on_disk || l.elsewhere == Elsewhere::Readable) {
            ++out.pending_files;
            out.pending_bytes += sealedSize(*l.file);
        } else if (l.elsewhere == Elsewhere::Archived) {
            ++out.waiting_for_restore;
            out.waiting_bytes += sealedSize(*l.file);
        } else if (l.elsewhere == Elsewhere::HeldBack) {
            ++out.source_unavailable;
        } else {
            ++out.missing;
        }
    }
    out.last_error = db::query::sync::Event::lastFailure(remote.ref());
    return out;
}

FillEstimate estimateFill(const storage::CloudEngine& engine, const storage::s3::pricing::PriceSubject& bucket) {
    using Elsewhere = storage::CloudEngine::Elsewhere;
    using sync::model::S3CostEstimate;
    namespace pricing = storage::s3::pricing;
    FillEstimate out;
    const auto add = [](FillEstimate::Part& part, const uint64_t bytes) {
        ++part.files;
        part.bytes += bytes;
    };

    const auto now = survey(engine, nullptr);
    std::map<const storage::Remote*, FillEstimate::Part> fetched;
    std::vector<uint64_t> sent;
    S3CostEstimate into;
    for (const auto& l : now.lacking) {
        const auto bytes = sealedSize(*l.file);
        if (!l.on_disk && l.elsewhere != Elsewhere::Readable) {
            if (l.elsewhere == Elsewhere::Archived) add(out.waiting_for_restore, bytes);
            else if (l.elsewhere == Elsewhere::HeldBack) ++out.source_unavailable;
            else ++out.missing;
            continue;
        }
        add(l.on_disk ? out.disk : fetched[l.from], bytes);
        add(out.upload, bytes);
        sent.push_back(bytes);
        into.put_requests += storage::CloudEngine::uploadPutRequests(bytes, true);
    }
    for (const auto& f : now.files) {
        ++out.files;
        out.bytes += sealedSize(*f);
    }
    if (!bucket.tier || bucket.tier->immediate_read) {
        std::ranges::sort(sent, std::greater<>());
        const auto sample = bucket_proof::sampleSize(sent.size(), kFillSampleMinimum);
        for (uint64_t i = 0; i < sample; ++i)
            if (out.check.bytes + sent[i] <= kFillSampleBytes) add(out.check, sent[i]);
    }

    const auto priced = [&](const pricing::PriceEstimateReport& report) -> std::optional<std::string> {
        if (!report.available) {
            if (!out.unpriced) out.unpriced = report.unavailable_reason;
            return std::nullopt;
        }
        out.currency = report.currency;
        return report.estimated_cost;
    };
    constexpr pricing::PriceEstimateOptions kListPrice{.mode = pricing::PriceEstimateMode::BudgetConservative};
    into.list_requests = 2 * (1 + out.upload.files / 1000);   // the first pass's listing and the last one's
    into.get_requests = out.check.files + 4;                  // and the manifest's load
    into.put_requests += 3 + out.upload.files / 8192;         // the manifest: layout hint, root, segments
    into.planned_upload_bytes = out.upload.bytes;
    into.planned_body_download_bytes = out.check.bytes;
    into.remote_index_objects = out.upload.files;
    out.upload.cost = priced(pricing::estimatePlannedS3Sync(bucket, into, kListPrice));
    for (auto& [remote, part] : fetched) {
        S3CostEstimate egress;
        egress.get_requests = part.files;
        egress.planned_body_download_bytes = part.bytes;
        part.cost = priced(pricing::estimatePlannedS3Sync(*remote, egress, kListPrice));
        out.fetched.push_back({.remote_id = remote->ref().id, .name = remote->row().name, .bucket = remote->row().bucket,
                               .part = part});
    }
    std::ranges::sort(out.fetched, {}, &FillEstimate::Source::remote_id);
    return out;
}

std::vector<OlderKeyUse> olderKeyUse(const storage::CloudEngine& engine, const uint32_t keyVersion) {
    const auto vaultId = engine.vault->id;
    std::unordered_map<std::string, FilePtr> live;
    for (auto& f : db::query::fs::File::listFilesInDir(vaultId))
        if (f && f->object_uid) live.emplace(engine.objectKeyOf(*f), std::move(f));
    std::unordered_map<std::string, uint32_t> trash;
    for (const auto& t : db::query::fs::File::listTrashedFiles(vaultId))
        if (t && t->object_uid && !t->encrypted_with_key_version)   // else its row keeps that key (migration 209)
            trash.emplace(engine.objectKeyOf(*t), t->id);
    const auto salvaged = db::query::vault::Key::salvageVersions(vaultId);   // nothing re-seals what is under these

    std::vector<OlderKeyUse> out;
    for (const auto& remote : engine.remotes()) {
        OlderKeyUse use{.remote = remote.get(), .objects = 0, .manifest = false};
        const auto deleted = db::query::sync::TrashPurge::deletedIn(remote->ref());
        const auto old = [&](const std::string& key, const fs::model::File& row) {
            if (const auto version = row.encrypted_with_key_version; version && !row.encryption_iv.empty())
                return version < keyVersion && std::ranges::find(salvaged, version) == salvaged.end();
            // Known from a listing only, which doesn't say what it is sealed under: old unless it is proven to be the
            // file's current content. An object of no file the vault has is nobody's.
            if (const auto it = live.find(key); it != live.end()) {
                const auto base = db::query::sync::Conflict::baseline(remote->ref(), it->second->id);
                return !sync::model::holdsGeneration(*it->second, row, base ? &*base : nullptr);
            }
            const auto it = trash.find(key);
            return it != trash.end() && !deleted.contains(it->second);
        };
        for (const auto& row : Index::listFiles(remote->ref()))
            if (const auto key = row ? keyOf(*row) : std::string{};
                row && row->size_bytes && vl::vaultfmt::keys::classify(key) == vl::vaultfmt::keys::KeyClass::Content && old(key, *row))
                ++use.objects;
        const auto manifest = db::query::sync::Manifest::keyVersions(remote->ref());
        use.manifest = manifest.published && (!manifest.root || *manifest.root < keyVersion);
        if (use.objects || use.manifest) out.push_back(use);
    }
    return out;
}

RotationEstimate estimateRotation(const storage::CloudEngine& engine) {
    using sync::model::S3CostEstimate;
    using storage::s3::archive::State;
    using Elsewhere = storage::CloudEngine::Elsewhere;
    namespace pricing = storage::s3::pricing;
    RotationEstimate out;
    const auto add = [](RotationEstimate::Part& part, const uint64_t bytes) {
        ++part.files;
        part.bytes += bytes;
    };
    const auto& remotes = engine.remotes();
    out.needs_confirmation = remotes.size() > 1;
    std::vector<S3CostEstimate> sent(remotes.size());
    for (const auto& remote : remotes)
        out.buckets.push_back({.remote_id = remote->ref().id, .name = remote->row().name, .bucket = remote->row().bucket,
                               .state = std::string(model::to_string(remote->state())),
                               .closed = !remote->syncs() || !remote->allowsWrites(), .upload = {}, .download = {},
                               .archived = {}, .early = {}});
    const auto at = [&](const storage::Remote* remote) {
        return static_cast<std::size_t>(std::ranges::find(remotes, remote, [](const auto& r) { return r.get(); }) - remotes.begin());
    };

    const auto indexed = indexReadOnce();
    for (const auto& f : db::query::fs::File::listFilesInDir(engine.vault->id)) {
        if (!f || vh::fs::isUploadStagingName(f->name) || f->encryption_iv.empty() || !f->size_bytes) continue;
        const auto bytes = content::newSealedSize(f->size_bytes);
        ++out.files;
        out.bytes += bytes;
        const bool opaque = engine.opaqueLayout();
        const auto key = opaque && !f->object_uid ? std::string{} : engine.objectKeyOf(*f);
        bool archived = false;
        for (const auto& remote : remotes)
            if (const auto row = indexed(*remote, key))
                archived |= storage::s3::archive::fromIndex(row->remote_storage_class, row->remote_restore_status).state !=
                            State::Readable;
        out.needs_confirmation |= archived;

        if (!engine.onDisk(f)) {
            const auto [where, from] = engine.elsewhere(*f, nullptr, indexed, false);
            if (where != Elsewhere::Readable) {
                if (where == Elsewhere::Archived) add(out.waiting_for_restore, bytes);
                else if (where == Elsewhere::HeldBack) ++out.source_unavailable;
                else ++out.missing;
                continue;
            }
            add(out.buckets[at(from)].download, bytes);
            // The other buckets get it from the one that took it first.
            if (const auto first = engine.storeOrder(*f, true); remotes.size() > 1 && !first.empty())
                for (std::size_t i = 1; i < remotes.size(); ++i) add(out.buckets[at(first.front())].download, bytes);
        }
        for (std::size_t i = 0; i < remotes.size(); ++i) {
            add(out.buckets[i].upload, bytes);
            sent[i].put_requests += storage::CloudEngine::uploadPutRequests(bytes, true);
            const auto row = indexed(*remotes[i], key);
            if (!row || !row->remote_storage_class) continue;
            const auto archive = storage::s3::archive::fromIndex(row->remote_storage_class, row->remote_restore_status);
            if (archive.state != State::Readable) add(out.buckets[i].archived, bytes);
            if (!remotes[i]->providerProfile()) continue;
            for (const auto& tier : remotes[i]->providerProfile()->storageTiers()) {
                if (tier.wire_class != row->remote_storage_class || !tier.minimum_storage_duration_days) continue;
                auto& early = out.buckets[i].early;
                auto it = std::ranges::find(early, *tier.wire_class, &RotationEstimate::Early::storage_class);
                if (it == early.end())
                    it = early.insert(early.end(), {.storage_class = *tier.wire_class,
                                                    .days = *tier.minimum_storage_duration_days, .part = {}});
                add(it->part, bytes);
                break;
            }
        }
    }

    const auto priced = [&](const storage::Remote& remote, const S3CostEstimate& estimate) -> std::optional<std::string> {
        const auto report = pricing::estimatePlannedS3Sync(remote, estimate,
                                                           {.mode = pricing::PriceEstimateMode::BudgetConservative});
        if (!report.available) {
            if (!out.unpriced) out.unpriced = report.unavailable_reason;
            return std::nullopt;
        }
        out.currency = report.currency;
        return report.estimated_cost;
    };
    for (std::size_t i = 0; i < remotes.size(); ++i) {
        auto& bucket = out.buckets[i];
        if (bucket.upload.files) {
            sent[i].planned_upload_bytes = bucket.upload.bytes;
            bucket.upload.cost = priced(*remotes[i], sent[i]);
        }
        if (bucket.download.files) {
            S3CostEstimate egress;
            egress.get_requests = bucket.download.files;
            egress.planned_body_download_bytes = bucket.download.bytes;
            bucket.download.cost = priced(*remotes[i], egress);
        }
    }
    return out;
}

bool finishFilling(const storage::CloudEngine& engine, const storage::Remote& remote, const unsigned int sampleMinimum) {
    const auto& name = remote.row().name;
    const auto vaultId = remote.ref().vault_id;
    const auto now = survey(engine, &remote);
    if (!now.lacking.empty()) return false;   // written while the pass ran

    uint64_t pages = 0;
    std::unordered_map<std::string, storage::s3::ObjectVersionInfo> listed;
    for (auto& object : bucket_proof::listAll(*remote.controller(), false, pages)) {
        if (!vl::vaultfmt::keys::isAllowedKey(object.key))
            throw std::runtime_error(fmt::format("the bucket of remote {} holds an object that isn't this vault's: {}", name,
                                                 object.key));
        auto key = object.key;
        listed.emplace(std::move(key), std::move(object));
    }
    uint64_t wrong = 0;
    for (const auto& [f, row] : now.held) {
        const auto key = engine.objectKeyOf(*f);
        const auto it = listed.find(key);
        if (it != listed.end() && row->remote_etag &&
            storage::s3::etag::unquoted(*row->remote_etag) == storage::s3::etag::unquoted(it->second.etag) &&
            it->second.size == sealedSize(*f))
            continue;
        ++wrong;
        Index::deleteKey(remote.ref(), key);
    }
    if (wrong) {
        log::Registry::sync()->warn("[RemoteFill] Vault {}: {} object(s) of remote {} are missing or are not what was sent; "
                                    "they are sent again", vaultId, wrong, name);
        return false;
    }

    if (const auto kids = db::query::vault::RecoveryGrants::missingIn(remote.ref()); !kids.empty())
        throw std::runtime_error(fmt::format("remote {} lacks {} of the vault's recovery envelopes", name, kids.size()));

    std::vector<bucket_proof::StoredObject> stored;
    for (const auto& [f, row] : now.held)
        stored.push_back({.file_id = f->id, .object_key = engine.objectKeyOf(*f), .generation = row->encryption_iv,
                          .etag = row->remote_etag});
    if (const auto mismatch = bucket_proof::manifestMismatch(remote.loadManifestFromBucket(), stored))
        throw std::runtime_error(fmt::format("remote {}: {}", name, *mismatch));

    std::vector<std::pair<FilePtr, FilePtr>> proven, unproven;
    uint64_t unreadable = 0;
    for (const auto& item : now.held) {
        if (item.first->encryption_iv.empty()) continue;   // an empty file: its object holds nothing to compare
        if (storage::s3::archive::fromIndex(item.second->remote_storage_class, item.second->remote_restore_status)
                .state != storage::s3::archive::State::Readable) {
            ++unreadable;
            if (!item.second->remote_verified)
                throw std::runtime_error(fmt::format(
                    "remote {} can't be proven to hold what was sent: its provider's ETags are no checksums, and objects in "
                    "storage class {} can't be read back without a restore", name,
                    item.second->remote_storage_class.value_or("")));
        } else {
            (item.second->remote_verified ? proven : unproven).push_back(item);
        }
    }

    const auto dir = stagingDir(remote.ref());
    const auto budget = engine.remote_policy()->s3_request_budget;
    const auto fits = [&](const uint64_t bytes) {
        const auto used = remote.s3RequestMetrics();
        return (!budget.max_get_requests || used.get_requests < *budget.max_get_requests) &&
               (!budget.max_downloaded_bytes || used.downloaded_bytes + bytes <= *budget.max_downloaded_bytes);
    };
    std::size_t read = 0;
    for (const auto& [f, row] : unproven) {
        const auto bytes = sealedSize(*f);
        const bool alone = !fits(bytes);
        if (alone && read > 0) break;
        if (alone) {
            constexpr uint64_t kErrorBody = uint64_t{1} << 20;
            const auto used = remote.s3RequestMetrics();
            auto raised = budget;
            if (raised.max_get_requests) raised.max_get_requests = used.get_requests + 1;
            if (raised.max_downloaded_bytes) raised.max_downloaded_bytes = used.downloaded_bytes + bytes + kErrorBody;
            remote.configureS3RequestBudget(raised);
        }
        engine.readBack(remote, *f, dir);
        row->remote_verified = true;
        Index::upsertFile(remote.ref(), row, "manifest");
        ++read;
        if (alone) break;
    }
    if (read < unproven.size()) {
        log::Registry::sync()->info("[RemoteFill] Vault {}: read back {} of the {} object(s) of remote {} that no checksum "
                                    "proves; the next passes read the rest", vaultId, read, unproven.size(), name);
        return false;
    }
    if (read == 0) {   // the sample is for a bucket whose content was never read
        uint64_t sampled = 0;
        for (const auto i : bucket_proof::sample(proven.size(), sampleMinimum)) {
            const auto bytes = sealedSize(*proven[i].first);
            if (sampled + bytes > kFillSampleBytes || !fits(bytes)) continue;
            engine.readBack(remote, *proven[i].first, dir);
            sampled += bytes;
        }
    }

    if (!remote.finishFilling()) return false;
    std::vector<std::string> confirmed;
    confirmed.reserve(now.held.size());
    for (const auto& [f, _] : now.held) confirmed.push_back(engine.objectKeyOf(*f));
    Index::markListed(remote.ref(), confirmed);
    log::Registry::audit()->info("[RemoteFill] Vault {}: remote {} holds all {} file(s) and is active ({} listing "
                                 "request(s), {} object(s) in a class that can't be read back)", vaultId, name,
                                 now.files.size(), pages, unreadable);
    return true;
}

}
