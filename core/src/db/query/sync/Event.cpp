#include "db/query/sync/Event.hpp"
#include "db/Transactions.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/Throughput.hpp"
#include "sync/model/Conflict.hpp"
#include "sync/model/ConflictArtifact.hpp"
#include "sync/model/Artifact.hpp"
#include "fs/model/File.hpp"
#include "db/encoding/timestamp.hpp"
#include "db/encoding/u8.hpp"
#include "config/Registry.hpp"

#include <stdexcept>
#include <utility>

namespace vh::db::query::sync {

using vh::db::encoding::timestampToString;
using vh::db::encoding::to_utf8_string;

static void build_event(pqxx::work& txn, const Event::EventPtr& event) {
    if (!event) return;

    {
        const auto res = txn.exec(pqxx::prepped{"sync_throughput.read_all_for_run"},
            pqxx::params{event->vault_id, event->run_uuid});
        if (res.empty()) return;
        for (const auto& row : res) event->throughputs.push_back(std::make_unique<vh::sync::model::Throughput>(row));
    }

    {
        const auto& res = txn.exec(pqxx::prepped{"sync_conflict.select_by_event"}, event->id);
        if (res.empty()) return;
        for (const auto& row : res) {
            const auto conflictId = row["id"].as<unsigned int>();
            const auto artifactRes = txn.exec(pqxx::prepped{"sync_conflict_artifact.select_by_conflict"}, conflictId);
            const auto reasonRes = txn.exec(pqxx::prepped{"sync_conflict_reason.select_by_conflict"}, conflictId);
            event->conflicts.push_back(std::make_shared<vh::sync::model::Conflict>(row, artifactRes, reasonRes));
        }
    }
}

void Event::create(const EventPtr& event) {
    const pqxx::params p {
        event->vault_id,
        timestampToString(event->timestamp_begin),
        std::string(vh::sync::model::Event::toString(event->status)),
        std::string(vh::sync::model::Event::toString(event->trigger)),
        event->retry_attempt,
        event->config_hash,
        event->remote_id
    };

    auto [id, uuid] = Transactions::exec("SyncQueries::createSyncEvent", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"sync_event.create"}, p);
        if (res.empty()) throw std::runtime_error("Failed to create sync event");
        const auto row = res.one_row_ref();
        return std::pair(row["id"].as<unsigned int>(), row["run_uuid"].as<std::string>());
    });
    event->id = id;
    event->run_uuid = std::move(uuid);
}

static void requireRecordedEvent(const Event::EventPtr& event) {
    if (!event || event->id == 0 || event->run_uuid.empty())
        throw std::logic_error("Cannot update a sync event without a persisted identity");
}

void Event::upsert(const EventPtr& event) {
    requireRecordedEvent(event);
    Transactions::exec("SyncQueries::upsertSyncEvent", [&](pqxx::work& txn) {
        if (const auto res = txn.exec(pqxx::prepped{"sync_event.upsert"}, event->getParams());
            res.empty()) throw std::runtime_error("Failed to upsert sync event");

        for (const auto& throughput : event->throughputs) {
            const pqxx::params p {
                event->vault_id,
                event->run_uuid,
                throughput->metricToString(),
                throughput->num_ops,
                throughput->failed_ops,
                throughput->size_bytes,
                throughput->duration_ms
            };
            if (const auto res = txn.exec(pqxx::prepped{"sync_throughput.upsert"}, p);
                res.empty()) throw std::runtime_error("Failed to upsert sync throughput");
        }

        for (const auto& conflict : event->conflicts) {
            // Open (unresolved) conflicts are one row per file, recorded by the pass itself
            // (db::query::sync::Conflict::applyPass, #187); this keeps the per-run history of auto-resolved ones.
            if (conflict->resolution == vh::sync::model::Conflict::Resolution::UNRESOLVED) continue;
            {
                const pqxx::params p {
                    conflict->event_id,
                    conflict->file_id,
                    conflict->typeToString(),
                    conflict->resolutionToString()
                };

                const auto res = txn.exec(pqxx::prepped{"sync_conflict.upsert"}, p);
                if (res.empty()) throw std::runtime_error("Failed to upsert sync conflict");
                conflict->id = res.one_row_ref()["id"].as<unsigned int>();
            }

            const auto upsertArtifact = [&txn, &conflict](const vh::sync::model::Artifact& artifact) {
                const auto& f = artifact.file;
                const pqxx::params p {
                    conflict->id,
                    artifact.sideToString(),
                    f->size_bytes,
                    f->mime_type,
                    f->content_hash,
                    timestampToString(f->updated_at),
                    f->encryption_iv,
                    f->encrypted_with_key_version,
                    to_utf8_string(f->backing_path.u8string())
                };
                if (const auto res = txn.exec(pqxx::prepped{"sync_conflict_artifact.upsert"}, p);
                    res.empty()) throw std::runtime_error("Failed to upsert sync conflict artifact");
            };

            upsertArtifact(conflict->artifacts.local);
            upsertArtifact(conflict->artifacts.upstream);

            for (auto& reason : conflict->reasons) {
                const pqxx::params p {
                    conflict->id,
                    reason.code,
                    reason.message
                };

                const auto res = txn.exec(pqxx::prepped{"sync_conflict_reason.upsert"}, p);
                if (res.empty()) throw std::runtime_error("Failed to upsert sync conflict reason");
                const auto row = res.one_row_ref();
                reason.id = row["id"].as<unsigned int>();
                reason.conflict_id = conflict->id;
            }
        }
    });
}

namespace {

// '' is what older servers stored where there was no error (#698).
constexpr const char* kRunColumns = "SELECT id, run_uuid, remote_id, status, trigger, retry_attempt, "
                                    "       EXTRACT(EPOCH FROM timestamp_begin::timestamptz)::bigint, "
                                    "       EXTRACT(EPOCH FROM timestamp_end::timestamptz)::bigint, "
                                    "       EXTRACT(EPOCH FROM heartbeat_at::timestamptz)::bigint, "
                                    "       num_ops_total, num_failed_ops, num_conflicts, bytes_up, bytes_down, "
                                    "       NULLIF(error_code, ''), NULLIF(error_message, ''), NULLIF(stall_reason, ''), "
                                    "       (SELECT r.name FROM vault_remote r WHERE r.id = sync_event.remote_id), "
                                    "       COALESCE(bucket, (SELECT r.bucket FROM vault_remote r WHERE r.id = sync_event.remote_id)), "
                                    "       failure::text, failed_operations::text, vault_id "
                                    "FROM sync_event ";

template <typename Row>
Event::Run syncRunFrom(const Row& row) {
    const auto error = row[15].template as<std::optional<std::string>>();
    const auto stalled = row[16].template as<std::optional<std::string>>();
    return {.id = row[0].template as<std::uint64_t>(), .vault_id = row[21].template as<unsigned int>(),
            .run_uuid = row[1].template as<std::string>(),
            .remote_id = row[2].template as<std::optional<std::uint64_t>>(), .status = row[3].template as<std::string>(),
            .trigger = row[4].template as<std::string>(), .retry_attempt = row[5].template as<std::uint64_t>(),
            .started_at = row[6].template as<std::time_t>(), .ended_at = row[7].template as<std::optional<std::time_t>>(),
            .heartbeat_at = row[8].template as<std::optional<std::time_t>>(), .num_ops_total = row[9].template as<std::uint64_t>(),
            .num_failed_ops = row[10].template as<std::uint64_t>(), .num_conflicts = row[11].template as<std::uint64_t>(),
            .bytes_up = row[12].template as<std::uint64_t>(), .bytes_down = row[13].template as<std::uint64_t>(),
            .error_code = row[14].template as<std::optional<std::string>>(),
            .error_message = error, .stall_reason = stalled,
            .failure = diag::fromStored(row[19].template as<std::optional<std::string>>(), stalled ? *stalled : error.value_or("")),
            .failed_operations = diag::failedFromStored(row[20].template as<std::optional<std::string>>()),
            .remote_name = row[17].template as<std::optional<std::string>>(),
            .bucket = row[18].template as<std::optional<std::string>>()};
}

}

std::vector<Event::Run> Event::runs(const unsigned int vaultId, const RunsWanted& wanted) {
    const auto number = [](const std::optional<std::uint64_t>& n) {
        return n ? std::optional(static_cast<long long>(*n)) : std::nullopt;
    };
    return Transactions::exec("SyncEvent::runs", [&](pqxx::work& txn) {
        std::vector<Run> out;
        for (const auto& row : txn.exec(std::string(kRunColumns) +
                                            "WHERE vault_id = $1 "
                                            "  AND ($2::bigint IS NULL OR timestamp_begin::timestamptz >= to_timestamp($2::bigint)) "
                                            "  AND ($3::bigint IS NULL OR timestamp_begin::timestamptz < to_timestamp($3::bigint)) "
                                            "  AND ($4::bigint IS NULL OR id < $4::bigint) "
                                            "ORDER BY id DESC LIMIT $5",
                                        pqxx::params{vaultId, number(wanted.since), number(wanted.until), number(wanted.before_id),
                                                     static_cast<long long>(wanted.limit)}))
            out.push_back(syncRunFrom(row));
        return out;
    });
}

std::optional<Event::Run> Event::run(const std::uint64_t id) {
    return Transactions::exec("SyncEvent::run", [&](pqxx::work& txn) -> std::optional<Run> {
        const auto res = txn.exec(std::string(kRunColumns) + "WHERE id = $1::bigint", pqxx::params{static_cast<long long>(id)});
        if (res.empty()) return std::nullopt;
        return syncRunFrom(res[0]);
    });
}

std::vector<Event::Run> Event::runsDuring(const std::uint64_t since, const std::uint64_t until, const std::size_t limit) {
    return Transactions::exec("SyncEvent::runsDuring", [&](pqxx::work& txn) {
        std::vector<Run> out;
        for (const auto& row : txn.exec(std::string(kRunColumns) +
                                            "WHERE timestamp_begin::timestamptz < to_timestamp($2::bigint) "
                                            "  AND COALESCE(timestamp_end, heartbeat_at, timestamp_begin)::timestamptz >= to_timestamp($1::bigint) "
                                            "ORDER BY timestamp_begin DESC, id DESC LIMIT $3",
                                        pqxx::params{static_cast<long long>(since), static_cast<long long>(until), static_cast<long long>(limit)}))
            out.push_back(syncRunFrom(row));
        return out;
    });
}

Event::EventPtr Event::getLatest(unsigned int vaultId) {
    constexpr unsigned int limit = 1;
    constexpr unsigned int offset = 0;

    return Transactions::exec("SyncQueries::getLatestSyncEvent", [&](pqxx::work& txn) -> EventPtr {
        const pqxx::params p { vaultId, limit, offset };
        const auto res = txn.exec(pqxx::prepped{"sync_event.list_for_vault"}, p);
        if (res.empty()) return nullptr;

        const auto event = std::make_shared<E>(res.one_row_ref());
        build_event(txn, event);
        return event;
    });
}

std::optional<std::string> Event::lastFailure(const ::vh::vault::model::RemoteRef remote) {
    return Transactions::exec("SyncQueries::lastFailure", [&](pqxx::work& txn) -> std::optional<std::string> {
        const auto res = txn.exec("SELECT status, COALESCE(NULLIF(error_message, ''), NULLIF(stall_reason, ''), "
                                  "       'the pass ended with status ' || status) FROM sync_event "
                                  "WHERE vault_id = $1 AND remote_id = $2 AND status IN ('success', 'stalled', 'error') "
                                  "ORDER BY timestamp_begin DESC, id DESC LIMIT 1",
                                  pqxx::params{remote.vault_id, remote.id});
        if (res.empty() || res[0][0].as<std::string>() == "success") return std::nullopt;
        return res[0][1].as<std::string>();
    });
}

std::optional<Event::LastPass> Event::lastPass(const ::vh::vault::model::RemoteRef remote) {
    return Transactions::exec("SyncQueries::lastPass", [&](pqxx::work& txn) -> std::optional<LastPass> {
        const auto res = txn.exec("SELECT status, EXTRACT(EPOCH FROM timestamp_begin)::bigint, "
                                  "       EXTRACT(EPOCH FROM timestamp_end)::bigint, "
                                  "       COALESCE(NULLIF(error_message, ''), NULLIF(stall_reason, '')) FROM sync_event "
                                  "WHERE vault_id = $1 AND remote_id = $2 AND timestamp_begin IS NOT NULL "
                                  "ORDER BY timestamp_begin DESC, id DESC LIMIT 1",
                                  pqxx::params{remote.vault_id, remote.id});
        if (res.empty()) return std::nullopt;
        return LastPass{.status = res[0][0].as<std::string>(), .started_at = res[0][1].as<std::time_t>(),
                        .finished_at = res[0][2].as<std::optional<std::time_t>>(),
                        .error = res[0][3].as<std::optional<std::string>>()};
    });
}

std::optional<std::time_t> Event::lastSuccess(const ::vh::vault::model::RemoteRef remote) {
    return Transactions::exec("SyncQueries::lastSuccess", [&](pqxx::work& txn) {
        return txn.exec("SELECT EXTRACT(EPOCH FROM MAX(timestamp_end))::bigint FROM sync_event "
                        "WHERE vault_id = $1 AND remote_id = $2 AND status = 'success'",
                        pqxx::params{remote.vault_id, remote.id}).one_field_ref().as<std::optional<std::time_t>>();
    });
}

Event::BucketChanges Event::bucketChanges(const ::vh::vault::model::RemoteRef remote, const std::chrono::days within) {
    return Transactions::exec("SyncQueries::bucketChanges", [&](pqxx::work& txn) {
        const auto r = txn.exec("SELECT COALESCE(SUM(bucket_put_back), 0), COALESCE(SUM(bucket_followed), 0), "
                                "       EXTRACT(EPOCH FROM MAX(timestamp_begin) "
                                "           FILTER (WHERE bucket_put_back > 0 OR bucket_followed > 0))::bigint, "
                                "       COALESCE((SELECT l.bucket_held FROM sync_event l WHERE l.vault_id = $1 "
                                "           AND l.remote_id = $2 AND l.status IN ('success', 'stalled') "
                                "           ORDER BY l.timestamp_begin DESC LIMIT 1), 0) "
                                "FROM sync_event WHERE vault_id = $1 AND remote_id = $2 "
                                "AND timestamp_begin > CURRENT_TIMESTAMP - make_interval(days => $3)",
                                pqxx::params{remote.vault_id, remote.id, static_cast<int>(within.count())}).one_row();
        return BucketChanges{.days = static_cast<uint32_t>(within.count()), .put_back = r[0].as<uint64_t>(),
                             .followed = r[1].as<uint64_t>(), .last_at = r[2].as<std::optional<std::time_t>>(),
                             .held = r[3].as<uint64_t>()};
    });
}

void Event::heartbeat(const EventPtr& event) {
    requireRecordedEvent(event);
    const auto done = event->soFar();
    Transactions::exec("SyncQueries::heartbeat", [&](pqxx::work& txn) {
        const pqxx::params p { event->vault_id, event->run_uuid, timestampToString(event->heartbeat_at),
                               done.ops, done.failed, done.bytes_up, done.bytes_down, event->files_planned, event->bytes_planned };
        if (const auto res = txn.exec(pqxx::prepped{"sync_event.touch_heartbeat"}, p);
            res.empty()) throw std::runtime_error("Failed to heartbeat sync event");
        for (const auto& m : done.metrics)
            txn.exec(pqxx::prepped{"sync_throughput.upsert"},
                     pqxx::params{event->vault_id, event->run_uuid, m.name, m.ops, m.failed, m.bytes, m.duration_ms});
    });
}

std::vector<Event::CutShort> Event::cutShort() {
    return Transactions::exec("SyncEvent::cutShort", [&](pqxx::work& txn) {
        std::vector<CutShort> out;
        // Of each bucket in use its newest run, where that one was cancelled. What it moved is in its throughput rows, by kind.
        for (const auto& row : txn.exec(
                 "SELECT l.vault_id, l.remote_id, l.run_uuid, l.trigger, EXTRACT(EPOCH FROM l.timestamp_begin)::bigint, "
                 "       COALESCE(EXTRACT(EPOCH FROM l.timestamp_end), EXTRACT(EPOCH FROM l.timestamp_begin))::bigint, "
                 "       COALESCE(l.stall_reason, ''), l.files_planned, l.bytes_planned, LEAST(t.files, l.files_planned), "
                 "       LEAST(t.bytes, l.bytes_planned) "
                 "FROM vault_remote r "
                 "CROSS JOIN LATERAL (SELECT * FROM sync_event e WHERE e.vault_id = r.vault_id AND e.remote_id = r.id "
                 "                    ORDER BY e.timestamp_begin DESC, e.id DESC LIMIT 1) l "
                 "CROSS JOIN LATERAL (SELECT COALESCE(SUM(s.num_ops - s.failed_ops), 0)::bigint AS files, "
                 "                           COALESCE(SUM(s.size_bytes), 0)::bigint AS bytes FROM sync_throughput s "
                 "                    WHERE s.vault_id = l.vault_id AND s.run_uuid = l.run_uuid "
                 "                      AND s.metric_type IN ('upload', 'download', 'index')) t "
                 "WHERE l.status = 'cancelled' AND l.files_planned > 0 ORDER BY l.vault_id, l.remote_id"))
            out.push_back({.remote = {.vault_id = row[0].as<uint32_t>(), .id = row[1].as<uint32_t>()},
                           .run_uuid = row[2].as<std::string>(), .trigger = row[3].as<std::string>(),
                           .started_at = row[4].as<std::time_t>(), .ended_at = row[5].as<std::time_t>(),
                           .reason = row[6].as<std::string>(), .files_planned = row[7].as<std::uint64_t>(),
                           .bytes_planned = row[8].as<std::uint64_t>(), .files = row[9].as<std::uint64_t>(),
                           .bytes = row[10].as<std::uint64_t>()});
        return out;
    });
}

std::size_t Event::closeInterrupted() {
    return Transactions::exec("SyncEvent::closeInterrupted", [&](pqxx::work& txn) {
        return static_cast<std::size_t>(
            txn.exec("UPDATE sync_event SET status = 'cancelled', stall_reason = $1, "
                     "       timestamp_end = GREATEST(timestamp_begin, heartbeat_at) "   // a NULL counts for nothing
                     "WHERE status IN ('pending', 'running')", pqxx::params{kServerStopped}).affected_rows());
    });
}

std::vector<Event::Failing> Event::vaultsFailing(const std::optional<unsigned int> vaultId) {
    return Transactions::exec("SyncEvent::vaultsFailing", [&](pqxx::work& txn) {
        std::vector<Failing> out;
        for (const auto& row : txn.exec(pqxx::prepped{"sync_event.vaults_failing"}, pqxx::params{kFailingRuns, vaultId})) {
            const auto error = row[1].as<std::optional<std::string>>();
            out.push_back({.vault_id = row[0].as<unsigned int>(), .error = error,
                           .last_at = row[2].as<std::optional<std::time_t>>(), .vault_name = row[3].as<std::string>(),
                           .runs = row[4].as<unsigned int>(), .since = row[5].as<std::optional<std::time_t>>(),
                           .failure = diag::fromStored(row[6].as<std::optional<std::string>>(), error.value_or(""))});
        }
        return out;
    });
}

std::vector<Event::Stalling> Event::bucketsStalling(const std::optional<unsigned int> vaultId) {
    return Transactions::exec("SyncEvent::bucketsStalling", [&](pqxx::work& txn) {
        std::vector<Stalling> out;
        for (const auto& row : txn.exec(pqxx::prepped{"sync_event.buckets_stalling"}, pqxx::params{kFailingRuns, vaultId}))
            out.push_back({.vault_id = row[0].as<unsigned int>(), .vault_name = row[1].as<std::string>(),
                           .remote_name = row[2].as<std::string>(), .reason = row[3].as<std::string>(),
                           .last_at = row[4].as<std::optional<std::time_t>>(), .runs = row[5].as<unsigned int>(),
                           .since = row[6].as<std::optional<std::time_t>>(),
                           .failure = diag::fromStored(row[7].as<std::optional<std::string>>(), row[3].as<std::string>())});
        return out;
    });
}

std::vector<unsigned int> Event::vaultsSynced(const std::optional<unsigned int> vaultId) {
    return Transactions::exec("SyncEvent::vaultsSynced", [&](pqxx::work& txn) {
        std::vector<unsigned int> out;
        for (const auto& row : txn.exec(pqxx::prepped{"sync_event.vaults_synced"}, pqxx::params{vaultId})) out.push_back(row[0].as<unsigned int>());
        return out;
    });
}

std::vector<Event::FailedRun> Event::failedBetween(const std::uint64_t since, const std::uint64_t until, const std::size_t limit) {
    return Transactions::exec("SyncEvent::failedBetween", [&](pqxx::work& txn) {
        std::vector<FailedRun> out;
        for (const auto& row : txn.exec("SELECT EXTRACT(EPOCH FROM e.timestamp_end)::bigint, e.vault_id, v.name, "
                                        "       COALESCE(NULLIF(e.error_message, ''), NULLIF(e.error_code, '')), e.id "
                                        "FROM sync_event e JOIN vault v ON v.id = e.vault_id "
                                        "WHERE e.status = 'error' AND e.timestamp_end >= to_timestamp($1::bigint) "
                                        "  AND e.timestamp_end < to_timestamp($2::bigint) "
                                        "ORDER BY e.timestamp_end DESC, e.id DESC LIMIT $3",
                                        pqxx::params{static_cast<long long>(since), static_cast<long long>(until),
                                                     static_cast<long long>(limit)}))
            out.push_back({.id = row[4].as<std::uint64_t>(), .at = static_cast<std::uint64_t>(row[0].as<long long>()),
                           .vault_id = row[1].as<unsigned int>(), .vault_name = row[2].as<std::string>(), .error = row[3].as<std::optional<std::string>>()});
        return out;
    });
}

void Event::purgeOld() {
    const auto& syncConfig = config::Registry::get().sync;

    const auto retention_days = syncConfig.event_audit_retention_days;
    const auto max_entries    = syncConfig.event_audit_max_entries;

    // TODO: expose these in config later, but hardcode for now.
    constexpr int batch_size  = 5000;
    constexpr int max_batches = 200;

    Transactions::exec("Event::purgeOldEvents", [&](pqxx::work& txn) {
        const pqxx::params p{
            retention_days,
            max_entries,
            batch_size,
            max_batches
        };

        txn.exec(pqxx::prepped{"sync_event.cleanup"}, p);
    });
}

}
