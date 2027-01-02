#include "db/query/fixes/Fix.hpp"

#include "db/Transactions.hpp"
#include "vault/model/APIKey.hpp"

#include <pqxx/pqxx>

#include <algorithm>

namespace vh::db::query::fixes {

namespace {

namespace rules = ::vh::diag::rules;

constexpr const char* kFixSelect =
    "SELECT f.id, f.rule, f.finding, f.vault_id, f.remote_id, f.run_id, f.code, f.value, f.automatic, f.applied_by, "
    "       EXTRACT(EPOCH FROM f.applied_at)::bigint AS at, f.state, EXTRACT(EPOCH FROM f.settled_at)::bigint AS settled, f.note, "
    "       f.after::text AS after, v.name AS vault_name, "
    "       COALESCE((SELECT r.name FROM vault_remote r WHERE r.id = f.remote_id "
    "                   AND (SELECT count(*) FROM vault_remote o WHERE o.vault_id = f.vault_id) > 1), '') AS remote_name "
    "FROM diag_fix f JOIN vault v ON v.id = f.vault_id ";

// The bucket of `f` had a sync that succeeded since the one it was about.
constexpr const char* kFixSucceededSince =
    "EXISTS (SELECT 1 FROM sync_event ok WHERE ok.vault_id = f.vault_id AND COALESCE(ok.remote_id, 0) = f.remote_id "
    "          AND ok.status = 'success' AND ok.id > f.run_id)";

// The rows that keep a rule from being tried by itself again: $1 rule, $2 vault, $3 bucket, $4 kRest in minutes.
std::string fixBlocks() {
    return std::string("SELECT 1 FROM diag_fix f WHERE f.rule = $1 AND f.vault_id = $2 AND f.remote_id = $3 AND f.automatic "
                       "AND (f.applied_at > now() - make_interval(mins => $4) OR (f.state <> 'fixed' AND NOT ") + kFixSucceededSince + "))";
}

std::vector<Fix::Done> fixesFrom(const pqxx::result& rows) {
    std::vector<Fix::Done> out;
    for (const auto& row : rows) {
        const auto* rule = rules::find(row["rule"].as<std::string>());
        if (!rule) continue;   // of a newer release
        const auto state = row["state"].as<std::string>();
        out.push_back({.rule = rule, .id = row["id"].as<std::uint64_t>(),
                       .remote = {.vault_id = row["vault_id"].as<std::uint32_t>(), .id = row["remote_id"].as<std::uint32_t>()},
                       .vault_name = row["vault_name"].as<std::string>(), .remote_name = row["remote_name"].as<std::string>(),
                       .finding = row["finding"].as<std::string>(), .run_id = row["run_id"].as<std::uint64_t>(),
                       .code = ::vh::diag::codeOf(row["code"].as<std::string>()), .value = row["value"].as<std::string>(),
                       .state = state == "fixed"        ? Fix::Done::State::Fixed
                                : state == "not_helped" ? Fix::Done::State::NotHelped
                                                        : Fix::Done::State::Trying,
                       .automatic = row["automatic"].as<bool>(), .by = row["applied_by"].as<std::string>(),
                       .at = row["at"].as<std::time_t>(), .settled_at = row["settled"].as<std::optional<std::time_t>>().value_or(0),
                       .note = row["note"].as<std::string>(),
                       .after = ::vh::diag::fromStored(row["after"].as<std::optional<std::string>>(), {})});
    }
    return out;
}

constexpr const char* kFixInsert =
    "INSERT INTO diag_fix (rule, finding, vault_id, remote_id, run_id, code, value, automatic, applied_by) ";

pqxx::params fixRow(const Fix::Rule& rule, const Fix::Trouble& t) {
    return {std::string(rule.id), t.remote.vault_id, t.remote.id};
}

std::string fixCode(const Fix::Trouble& t) { return t.failure ? std::string(::vh::diag::entryOf(t.failure->code).id) : std::string{}; }

// One at a time for the whole table: claims are rare, and both looks and writes of one are in it.
void fixLock(pqxx::work& txn) { txn.exec("SELECT pg_advisory_xact_lock(hashtext('diag_fix'))"); }

}

std::vector<Fix::Trouble> Fix::troubles(const std::optional<std::uint32_t> vaultId) {
    return Transactions::exec("DiagFix::troubles", [&](pqxx::work& txn) {
        std::vector<Trouble> out;
        const auto rows = txn.exec(
            "SELECT v.id, v.name, COALESCE(b.id, 0) AS remote_id, CASE WHEN b.several THEN b.name ELSE '' END AS remote_name, "
            "       r.id AS run_id, r.status, r.failure::text AS failure, r.said, r.quiet, streak.runs, "
            "       k.id AS key_id, k.provider, k.region, COALESCE(k.endpoint, '') AS endpoint, k.auth, k.origin, "
            "       (SELECT count(*) FROM vault_remote u WHERE u.api_key_id = k.id) AS buckets "
            "FROM vault v JOIN sync s ON s.vault_id = v.id AND s.enabled "
            "CROSS JOIN LATERAL ("
            "  SELECT vr.id, vr.name, vr.state, vr.api_key_id, count(*) OVER () > 1 AS several FROM vault_remote vr WHERE vr.vault_id = v.id "
            "  UNION ALL "
            "  SELECT NULL, '', 'active', NULL, FALSE WHERE NOT EXISTS (SELECT 1 FROM vault_remote vr WHERE vr.vault_id = v.id)"
            ") b "
            "CROSS JOIN LATERAL ("
            "  SELECT e.id, e.status, e.failure, COALESCE(NULLIF(e.error_message, ''), e.stall_reason, '') AS said, "
            "         GREATEST(EXTRACT(EPOCH FROM now() - COALESCE(e.heartbeat_at, e.timestamp_begin)), 0)::bigint AS quiet "
            "  FROM sync_event e WHERE e.vault_id = v.id AND e.remote_id IS NOT DISTINCT FROM b.id "
            "    AND (e.status IN ('success', 'error', 'stalled') "
            "         OR (e.status = 'running' AND COALESCE(e.heartbeat_at, e.timestamp_begin) <= now() - make_interval(secs => $1))) "
            "  ORDER BY e.timestamp_begin DESC, e.id DESC LIMIT 1"
            ") r "
            "LEFT JOIN LATERAL ("
            "  SELECT o.timestamp_begin AS begun, o.id FROM sync_event o "
            "  WHERE o.vault_id = v.id AND o.remote_id IS NOT DISTINCT FROM b.id AND o.status = 'success' "
            "  ORDER BY o.timestamp_begin DESC, o.id DESC LIMIT 1"
            ") ok ON TRUE "
            "CROSS JOIN LATERAL ("
            "  SELECT count(*) AS runs FROM sync_event e WHERE e.vault_id = v.id AND e.remote_id IS NOT DISTINCT FROM b.id "
            "    AND e.status IN ('error', 'stalled') AND e.timestamp_begin >= COALESCE(ok.begun, '-infinity') "
            "    AND (e.timestamp_begin, e.id) > (COALESCE(ok.begun, '-infinity'), COALESCE(ok.id, 0))"
            ") streak "
            "LEFT JOIN api_keys k ON k.id = b.api_key_id "
            "WHERE v.is_active AND v.deleted_at IS NULL AND ($2::integer IS NULL OR v.id = $2) AND b.state IN ('active', 'filling') "
            "  AND r.status <> 'success' ORDER BY v.id, b.id",
            pqxx::params{static_cast<double>(std::chrono::seconds(rules::kStandsStillAfter).count()), vaultId});
        for (const auto& row : rows) {
            const auto status = row["status"].as<std::string>();
            Trouble t{.remote = {.vault_id = row["id"].as<std::uint32_t>(), .id = row["remote_id"].as<std::uint32_t>()},
                      .vault_name = row["name"].as<std::string>(), .remote_name = row["remote_name"].as<std::string>(),
                      .kind = status == "error"     ? Trouble::Kind::Failed
                              : status == "stalled" ? Trouble::Kind::Stalled
                                                    : Trouble::Kind::StandsStill,
                      .run_id = row["run_id"].as<std::uint64_t>(), .runs = row["runs"].as<unsigned>()};
            if (t.kind == Trouble::Kind::StandsStill) t.quiet = std::chrono::seconds(row["quiet"].as<std::int64_t>());
            else t.failure = ::vh::diag::fromStored(row["failure"].as<std::optional<std::string>>(), row["said"].as<std::string>());
            if (!row["key_id"].is_null())
                t.key = {.id = row["key_id"].as<std::uint32_t>(),
                         .provider = ::vh::vault::model::s3_provider_from_string(row["provider"].as<std::string>()),
                         .region = row["region"].as<std::string>(), .endpoint = row["endpoint"].as<std::string>(),
                         .roles_anywhere = row["auth"].as<std::string>() == "roles_anywhere",
                         .cloud_issued = row["origin"].as<std::string>() == "cloud", .buckets = row["buckets"].as<unsigned>()};
            out.push_back(std::move(t));
        }
        return out;
    });
}

bool Fix::claimable(const Rule& rule, const Trouble& trouble) {
    return Transactions::exec("DiagFix::claimable", [&](pqxx::work& txn) {
        auto p = fixRow(rule, trouble);
        p.append(static_cast<int>(kRest.count()));
        return txn.exec("SELECT NOT EXISTS (" + fixBlocks() + ")", p).one_field().as<bool>();
    });
}

std::optional<std::uint64_t> Fix::claim(const Rule& rule, const Trouble& trouble) {
    return Transactions::exec("DiagFix::claim", [&](pqxx::work& txn) -> std::optional<std::uint64_t> {
        fixLock(txn);
        auto p = fixRow(rule, trouble);
        p.append(static_cast<int>(kRest.count()));
        p.append(std::string(rules::findingOf(trouble.kind)));
        p.append(static_cast<std::int64_t>(trouble.run_id));
        p.append(fixCode(trouble));
        p.append(rules::valueOf(rule, trouble));
        const auto row = txn.exec(std::string(kFixInsert) + "SELECT $1, $5, $2, $3, $6, $7, $8, TRUE, '' WHERE NOT EXISTS (" + fixBlocks() +
                                  ") RETURNING id", p);
        return row.empty() ? std::nullopt : std::make_optional(row[0][0].as<std::uint64_t>());
    });
}

std::optional<std::uint64_t> Fix::add(const Rule& rule, const Trouble& trouble, const std::string& by) {
    return Transactions::exec("DiagFix::add", [&](pqxx::work& txn) -> std::optional<std::uint64_t> {
        fixLock(txn);
        auto p = fixRow(rule, trouble);
        p.append(std::string(rules::findingOf(trouble.kind)));
        p.append(static_cast<std::int64_t>(trouble.run_id));
        p.append(fixCode(trouble));
        p.append(rules::valueOf(rule, trouble));
        p.append(by);
        const auto row = txn.exec(std::string(kFixInsert) + "SELECT $1, $4, $2, $3, $5, $6, $7, FALSE, $8 WHERE NOT EXISTS ("
                                  "SELECT 1 FROM diag_fix f WHERE f.rule = $1 AND f.vault_id = $2 AND f.remote_id = $3 AND f.state = 'trying' "
                                  "AND f.run_id = $5) RETURNING id", p);
        return row.empty() ? std::nullopt : std::make_optional(row[0][0].as<std::uint64_t>());
    });
}

void Fix::couldNot(const std::uint64_t id, const std::string& note) {
    Transactions::exec("DiagFix::couldNot", [&](pqxx::work& txn) {
        txn.exec("UPDATE diag_fix SET state = 'not_helped', settled_at = now(), note = $2 WHERE id = $1 AND state = 'trying'",
                 pqxx::params{static_cast<std::int64_t>(id), note});
    });
}

std::vector<Fix::Done> Fix::settle() {
    return Transactions::exec("DiagFix::settle", [&](pqxx::work& txn) -> std::vector<Done> {
        std::vector<std::int64_t> settled;
        const auto note = [&](const pqxx::result& rows) {
            for (const auto& row : rows) settled.push_back(row[0].as<std::int64_t>());
        };
        // The first one that ended, whichever started it. A cancelled one says nothing: the next does.
        note(txn.exec("UPDATE diag_fix f SET state = CASE WHEN r.status = 'success' THEN 'fixed' ELSE 'not_helped' END, settled_at = now(), "
                      "       settled_run = r.id, after = CASE WHEN r.status = 'success' THEN NULL ELSE r.failure END "
                      "FROM (SELECT DISTINCT ON (t.id) t.id AS fix, e.id, e.status, e.failure FROM diag_fix t "
                      "      JOIN sync_event e ON e.vault_id = t.vault_id AND COALESCE(e.remote_id, 0) = t.remote_id AND e.id > t.run_id "
                      "                       AND e.status IN ('success', 'error', 'stalled') "
                      "      WHERE t.state = 'trying' ORDER BY t.id, e.id) r "
                      "WHERE r.fix = f.id RETURNING f.id"));
        note(txn.exec("UPDATE diag_fix f SET state = 'not_helped', settled_at = now(), note = 'the old sync did not end, which only a restart of "
                      "Vaulthalla can force' "
                      "WHERE f.state = 'trying' AND f.rule = 'restart_sync' AND f.applied_at < now() - make_interval(mins => $1) "
                      "  AND EXISTS (SELECT 1 FROM sync_event e WHERE e.id = f.run_id AND e.status = 'running') RETURNING f.id",
                      pqxx::params{static_cast<int>(kEndsWithin.count())}));
        if (settled.empty()) return {};
        return fixesFrom(txn.exec(std::string(kFixSelect) + "WHERE f.id = ANY($1::bigint[]) ORDER BY f.id", pqxx::params{settled}));
    });
}

std::vector<Fix::Done> Fix::ofOpenIncidents() {
    return Transactions::exec("DiagFix::ofOpenIncidents", [&](pqxx::work& txn) {
        return fixesFrom(txn.exec(std::string(kFixSelect) +
                                  "WHERE f.id IN (SELECT max(id) FROM diag_fix GROUP BY rule, vault_id, remote_id) AND f.state <> 'fixed' "
                                  "AND v.deleted_at IS NULL AND NOT " + kFixSucceededSince + " ORDER BY f.id DESC"));
    });
}

std::vector<Fix::Done> Fix::helpedSince(const std::chrono::hours ago) {
    return Transactions::exec("DiagFix::helpedSince", [&](pqxx::work& txn) {
        return fixesFrom(txn.exec(std::string(kFixSelect) + "WHERE f.state = 'fixed' AND v.deleted_at IS NULL "
                                  "AND f.settled_at > now() - make_interval(hours => $1) ORDER BY f.id DESC LIMIT 50",
                                  pqxx::params{static_cast<int>(ago.count())}));
    });
}

std::vector<Fix::Done> Fix::between(const std::uint64_t since, const std::uint64_t until, const std::size_t limit) {
    return Transactions::exec("DiagFix::between", [&](pqxx::work& txn) {
        return fixesFrom(txn.exec(std::string(kFixSelect) + "WHERE f.applied_at >= to_timestamp($1::bigint) AND f.applied_at < "
                                  "to_timestamp($2::bigint) ORDER BY f.applied_at DESC, f.id DESC LIMIT $3",
                                  pqxx::params{static_cast<std::int64_t>(since), static_cast<std::int64_t>(until),
                                               static_cast<std::int64_t>(limit)}));
    });
}

std::optional<Fix::Done> Fix::get(const std::uint64_t id) {
    return Transactions::exec("DiagFix::get", [&](pqxx::work& txn) -> std::optional<Done> {
        auto found = fixesFrom(txn.exec(std::string(kFixSelect) + "WHERE f.id = $1", pqxx::params{static_cast<std::int64_t>(id)}));
        return found.empty() ? std::nullopt : std::make_optional(std::move(found.front()));
    });
}

std::map<std::string, Fix::Count> Fix::counts() {
    return Transactions::exec("DiagFix::counts", [&](pqxx::work& txn) {
        std::map<std::string, Count> out;
        for (const auto& row : txn.exec("SELECT rule, count(*), count(*) FILTER (WHERE state = 'fixed'), EXTRACT(EPOCH FROM max(applied_at))::bigint "
                                        "FROM diag_fix GROUP BY rule"))
            out[row[0].as<std::string>()] = {.applied = row[1].as<std::uint64_t>(), .helped = row[2].as<std::uint64_t>(),
                                             .last_at = row[3].as<std::time_t>()};
        return out;
    });
}

std::optional<RemoteRef> Fix::bucketOfRun(const std::uint64_t runId) {
    return Transactions::exec("DiagFix::bucketOfRun", [&](pqxx::work& txn) -> std::optional<RemoteRef> {
        const auto rows = txn.exec("SELECT vault_id, COALESCE(remote_id, 0) FROM sync_event WHERE id = $1",
                                   pqxx::params{static_cast<std::int64_t>(runId)});
        if (rows.empty()) return std::nullopt;
        return RemoteRef{.vault_id = rows[0][0].as<std::uint32_t>(), .id = rows[0][1].as<std::uint32_t>()};
    });
}

void Fix::purge() {
    Transactions::exec("DiagFix::purge", [&](pqxx::work& txn) {
        txn.exec(std::string("DELETE FROM diag_fix f WHERE f.applied_at < now() - INTERVAL '90 days' AND (f.state = 'fixed' OR ") +
                 kFixSucceededSince + ")");
    });
}

}
