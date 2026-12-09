#include "db/query/cloud/Storage.hpp"

#include "crypto/id/ObjectUid.hpp"
#include "db/Transactions.hpp"

#include <vl/keykit/uid.hpp>

#include <pqxx/pqxx>

namespace vh::db::query::cloud {

// Named, not anonymous: the unity build joins this file with others.
namespace cloud_storage_detail {

std::string epoch(const char* column) {
    return std::string("EXTRACT(EPOCH FROM ") + column + ")::BIGINT AS " + column;
}

const std::string& vaultColumns() {
    static const std::string columns =
        "vault_id, vault_uid, switch, switch_by, " + epoch("switch_at") + ", state, reason, bucket, bucket_id, "
        "s3_endpoint, region, api_key_id, key_id, key_state, key_access, retention_days, retention_sent, "
        "label_generation, enrolled_version, " + epoch("enroll_behind_since") + ", attempts, " +
        epoch("next_attempt_at") + ", last_error, " + epoch("registered_at") + ", " + epoch("ready_at") + ", " +
        epoch("active_at") + ", " + epoch("moved_at") + ", " + epoch("ejected_at") + ", " + epoch("ended_at") + ", " +
        epoch("updated_at");
    return columns;
}

template <class T>
std::optional<T> opt(const pqxx::field_ref f) {
    if (f.is_null()) return std::nullopt;
    return f.as<T>();
}

std::optional<std::time_t> optTime(const pqxx::field_ref f) {
    if (f.is_null()) return std::nullopt;
    return static_cast<std::time_t>(f.as<int64_t>());
}

VaultStorageRow rowOf(const pqxx::row_ref r) {
    VaultStorageRow row;
    row.vault_id = r["vault_id"].as<uint32_t>();
    row.vault_uid = r["vault_uid"].as<std::string>();
    row.switch_state = r["switch"].as<std::string>();
    row.switch_by = r["switch_by"].as<std::string>();
    row.switch_at = optTime(r["switch_at"]).value_or(0);
    row.state = r["state"].as<std::string>();
    row.reason = opt<std::string>(r["reason"]);
    row.bucket = opt<std::string>(r["bucket"]);
    row.bucket_id = opt<std::string>(r["bucket_id"]);
    row.s3_endpoint = opt<std::string>(r["s3_endpoint"]);
    row.region = opt<std::string>(r["region"]);
    row.api_key_id = opt<uint32_t>(r["api_key_id"]);
    row.key_id = opt<std::string>(r["key_id"]);
    row.key_state = r["key_state"].as<std::string>();
    row.key_access = opt<std::string>(r["key_access"]);
    row.retention_days = opt<uint32_t>(r["retention_days"]);
    row.retention_sent = opt<uint32_t>(r["retention_sent"]);
    row.label_generation = opt<uint32_t>(r["label_generation"]);
    row.enrolled_version = opt<uint32_t>(r["enrolled_version"]);
    row.enroll_behind_since = optTime(r["enroll_behind_since"]);
    row.attempts = r["attempts"].as<uint32_t>();
    row.next_attempt_at = optTime(r["next_attempt_at"]);
    row.last_error = opt<std::string>(r["last_error"]);
    row.registered_at = optTime(r["registered_at"]);
    row.ready_at = optTime(r["ready_at"]);
    row.active_at = optTime(r["active_at"]);
    row.moved_at = optTime(r["moved_at"]);
    row.ejected_at = optTime(r["ejected_at"]);
    row.ended_at = optTime(r["ended_at"]);
    row.updated_at = optTime(r["updated_at"]).value_or(0);
    return row;
}

std::optional<int64_t> t(const std::optional<std::time_t>& v) {
    return v ? std::optional<int64_t>(static_cast<int64_t>(*v)) : std::nullopt;
}

const std::string& requestColumns() {
    static const std::string columns =
        "id, kind, vault_id, vault_uid, requested_by_id, requested_by, " + epoch("requested_at") + ", " +
        epoch("expires_at") + ", account_key_generation, account_key_fingerprint, state, resolved_by, " +
        epoch("resolved_at") + ", reason";
    return columns;
}

StorageRequestRow requestOf(const pqxx::row_ref r) {
    StorageRequestRow row;
    row.id = r["id"].as<uint64_t>();
    row.kind = r["kind"].as<std::string>();
    row.vault_id = opt<uint32_t>(r["vault_id"]);
    row.vault_uid = opt<std::string>(r["vault_uid"]);
    row.requested_by_id = opt<uint32_t>(r["requested_by_id"]);
    row.requested_by = r["requested_by"].as<std::string>();
    row.requested_at = optTime(r["requested_at"]).value_or(0);
    row.expires_at = optTime(r["expires_at"]).value_or(0);
    row.account_key_generation = r["account_key_generation"].as<uint32_t>();
    row.account_key_fingerprint = r["account_key_fingerprint"].as<std::string>();
    row.state = r["state"].as<std::string>();
    row.resolved_by = opt<std::string>(r["resolved_by"]);
    row.resolved_at = optTime(r["resolved_at"]);
    row.reason = opt<std::string>(r["reason"]);
    return row;
}

void setNewVaults(pqxx::work& txn, const bool on, const std::optional<NewVaultsConsent>& consent) {
    const auto c = on ? consent : std::nullopt;
    txn.exec("INSERT INTO cloud_storage_account (singleton, new_vaults, new_vaults_by, new_vaults_at, new_vaults_channel, "
             "new_vaults_generation, new_vaults_fingerprint) VALUES (TRUE, $1, $2, to_timestamp($3), $4, $5, $6) "
             "ON CONFLICT (singleton) DO UPDATE SET new_vaults = EXCLUDED.new_vaults, new_vaults_by = "
             "EXCLUDED.new_vaults_by, new_vaults_at = EXCLUDED.new_vaults_at, new_vaults_channel = "
             "EXCLUDED.new_vaults_channel, new_vaults_generation = EXCLUDED.new_vaults_generation, "
             "new_vaults_fingerprint = EXCLUDED.new_vaults_fingerprint, updated_at = now()",
             pqxx::params{on, c ? std::optional(c->by) : std::nullopt,
                          c ? std::optional<int64_t>(static_cast<int64_t>(c->at)) : std::nullopt,
                          c ? std::optional(c->channel) : std::nullopt,
                          c ? std::optional<int64_t>(c->generation) : std::nullopt,
                          c ? std::optional(c->fingerprint) : std::nullopt});
}

bool resolveRequest(pqxx::work& txn, const uint64_t id, const std::string& state, const std::string& by,
                    const std::time_t at, const std::optional<std::string>& reason) {
    return txn.exec("UPDATE cloud_storage_request SET state = $2, resolved_by = $3, resolved_at = to_timestamp($4), "
                    "reason = $5 WHERE id = $1 AND state = 'pending'",
                    pqxx::params{static_cast<int64_t>(id), state, by, static_cast<int64_t>(at),
                                 reason ? std::optional(reason->substr(0, 200)) : std::nullopt})
               .affected_rows() == 1;
}

constexpr const char* kManagedStates = "('registered', 'waiting', 'keyed', 'attaching', 'active', 'detaching')";

}

std::optional<StorageAccountRow> CloudStorage::account() {
    namespace d = cloud_storage_detail;
    return Transactions::read("cloud::CloudStorage::account", [&](pqxx::transaction_base& txn) -> std::optional<StorageAccountRow> {
        const auto res = txn.exec("SELECT state, plan, quota_bytes, storage_access, cause, used_bytes, usage_day, "
                                  "account_key_confirmed, provider, ejection::text, billing::text, " + d::epoch("fetched_at") +
                                  ", fetch_error, new_vaults, " + d::epoch("enabled_at") + ", offer_open, " +
                                  d::epoch("fast_until") + ", " + d::epoch("ended_seen_at") + ", " +
                                  d::epoch("ended_confirmed_at") + ", ended_confirmed_by, new_vaults_by, " + d::epoch("new_vaults_at") +
                                  ", new_vaults_channel, new_vaults_generation, new_vaults_fingerprint FROM "
                                  "cloud_storage_account");
        if (res.empty()) return std::nullopt;
        const auto& r = res[0];
        StorageAccountRow row;
        row.state = d::opt<std::string>(r[0]);
        row.plan = d::opt<std::string>(r[1]);
        if (const auto q = d::opt<int64_t>(r[2])) row.quota_bytes = static_cast<uint64_t>(*q);
        row.storage_access = d::opt<std::string>(r[3]);
        row.cause = d::opt<std::string>(r[4]);
        if (const auto u = d::opt<int64_t>(r[5])) row.used_bytes = static_cast<uint64_t>(*u);
        row.usage_day = d::opt<std::string>(r[6]);
        row.account_key_confirmed = d::opt<bool>(r[7]);
        row.provider = d::opt<std::string>(r[8]);
        if (!r[9].is_null()) row.ejection = nlohmann::json::parse(r[9].as<std::string>(), nullptr, false);
        if (!r[10].is_null()) row.billing = nlohmann::json::parse(r[10].as<std::string>(), nullptr, false);
        row.fetched_at = d::optTime(r[11]);
        row.fetch_error = d::opt<std::string>(r[12]);
        row.new_vaults = r[13].as<bool>();
        row.enabled_at = d::optTime(r[14]);
        row.offer_open = r[15].as<bool>();
        row.fast_until = d::optTime(r[16]);
        row.ended_seen_at = d::optTime(r[17]);
        row.ended_confirmed_at = d::optTime(r[18]);
        row.ended_confirmed_by = d::opt<std::string>(r[19]);
        if (!r[20].is_null() && !r[22].is_null() && !r[23].is_null() && !r[24].is_null())
            row.new_vaults_consent = NewVaultsConsent{.by = r[20].as<std::string>(), .at = d::optTime(r[21]).value_or(0),
                                                      .channel = r[22].as<std::string>(),
                                                      .generation = r[23].as<uint32_t>(),
                                                      .fingerprint = r[24].as<std::string>()};
        return row;
    });
}

void CloudStorage::saveFetched(const FetchedAccount& f) {
    Transactions::exec("cloud::CloudStorage::saveFetched", [&](pqxx::work& txn) {
        const auto ejection = f.ejection.is_null() ? std::optional<std::string>() : std::optional(f.ejection.dump());
        const auto billing = f.billing.is_null() ? std::optional<std::string>() : std::optional(f.billing.dump());
        txn.exec("INSERT INTO cloud_storage_account (singleton, state, plan, quota_bytes, storage_access, cause, used_bytes, "
                 "usage_day, account_key_confirmed, provider, ejection, billing, fetched_at, fetch_error, updated_at, ended_seen_at) "
                 "VALUES (TRUE, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11::jsonb, now(), NULL, now(), "
                 "CASE WHEN $1 = 'ended' THEN now() END) "
                 "ON CONFLICT (singleton) DO UPDATE SET state = EXCLUDED.state, plan = EXCLUDED.plan, quota_bytes = "
                 "EXCLUDED.quota_bytes, storage_access = EXCLUDED.storage_access, cause = EXCLUDED.cause, used_bytes = "
                 "EXCLUDED.used_bytes, usage_day = EXCLUDED.usage_day, account_key_confirmed = "
                 "EXCLUDED.account_key_confirmed, provider = EXCLUDED.provider, ejection = EXCLUDED.ejection, billing = "
                 "EXCLUDED.billing, fetched_at = now(), fetch_error = NULL, updated_at = now(), "
                 "ended_seen_at = CASE WHEN EXCLUDED.state = 'ended' THEN COALESCE(cloud_storage_account.ended_seen_at, "
                 "now()) END, ended_confirmed_at = CASE WHEN EXCLUDED.state = 'ended' THEN "
                 "cloud_storage_account.ended_confirmed_at END, ended_confirmed_by = CASE WHEN EXCLUDED.state = 'ended' "
                 "THEN cloud_storage_account.ended_confirmed_by END",
                 pqxx::params{f.state, f.plan, static_cast<int64_t>(f.quota_bytes), f.storage_access, f.cause,
                              f.used_bytes ? std::optional<int64_t>(static_cast<int64_t>(*f.used_bytes)) : std::nullopt,
                              f.usage_day, f.account_key_confirmed, f.provider, ejection, billing});
    });
}

void CloudStorage::saveFetchError(const std::string& error) {
    Transactions::exec("cloud::CloudStorage::saveFetchError", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO cloud_storage_account (singleton, fetch_error) VALUES (TRUE, $1) ON CONFLICT (singleton) DO "
                 "UPDATE SET fetch_error = EXCLUDED.fetch_error, updated_at = now()",
                 pqxx::params{error.substr(0, 500)});
    });
}

void CloudStorage::setNewVaults(const bool on, const std::optional<NewVaultsConsent>& consent) {
    Transactions::exec("cloud::CloudStorage::setNewVaults", [&](pqxx::work& txn) {
        cloud_storage_detail::setNewVaults(txn, on, consent);
    });
}

bool CloudStorage::recordCarriedConsent(const NewVaultsConsent& c) {
    return Transactions::exec("cloud::CloudStorage::recordCarriedConsent", [&](pqxx::work& txn) {
        return txn.exec("UPDATE cloud_storage_account SET new_vaults_by = $1, new_vaults_at = to_timestamp($2), "
                        "new_vaults_channel = $3, new_vaults_generation = $4, new_vaults_fingerprint = $5, updated_at = "
                        "now() WHERE new_vaults AND new_vaults_fingerprint IS NULL",
                        pqxx::params{c.by, static_cast<int64_t>(c.at), c.channel, static_cast<int64_t>(c.generation),
                                     c.fingerprint})
                   .affected_rows() > 0;
    });
}

bool CloudStorage::markEnabled() {
    return Transactions::exec("cloud::CloudStorage::markEnabled", [&](pqxx::work& txn) {
        return txn.exec("UPDATE cloud_storage_account SET enabled_at = now(), updated_at = now() WHERE enabled_at IS NULL")
                   .affected_rows() > 0;
    });
}

void CloudStorage::setOfferOpen(const bool open) {
    Transactions::exec("cloud::CloudStorage::setOfferOpen", [&](pqxx::work& txn) {
        txn.exec("UPDATE cloud_storage_account SET offer_open = $1, updated_at = now()", pqxx::params{open});
    });
}

void CloudStorage::setFastUntil(const std::time_t until) {
    Transactions::exec("cloud::CloudStorage::setFastUntil", [&](pqxx::work& txn) {
        txn.exec("UPDATE cloud_storage_account SET fast_until = to_timestamp($1), updated_at = now()",
                 pqxx::params{static_cast<int64_t>(until)});
    });
}

bool CloudStorage::confirmEnded(const std::string& by) {
    return Transactions::exec("cloud::CloudStorage::confirmEnded", [&](pqxx::work& txn) {
        return txn.exec("UPDATE cloud_storage_account SET ended_confirmed_at = now(), ended_confirmed_by = $1, updated_at = "
                        "now() WHERE state = 'ended' AND ended_seen_at IS NOT NULL",
                        pqxx::params{by})
                   .affected_rows() > 0;
    });
}

void CloudStorage::clearAccount() {
    Transactions::exec("cloud::CloudStorage::clearAccount", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM cloud_storage_account");
    });
}

std::pair<StorageRequestRow, bool> CloudStorage::addRequest(const StorageRequestRow& row) {
    namespace d = cloud_storage_detail;
    return Transactions::exec("cloud::CloudStorage::addRequest", [&](pqxx::work& txn) -> std::pair<StorageRequestRow, bool> {
        // One pending request per vault and one for the standing policy (partial unique indexes); the lock keeps two
        // console clicks from racing into a unique violation.
        txn.exec("LOCK TABLE cloud_storage_request IN SHARE ROW EXCLUSIVE MODE");
        const auto existing =
            row.kind == "vault"
                ? txn.exec("SELECT " + d::requestColumns() + " FROM cloud_storage_request WHERE state = 'pending' AND "
                           "kind = 'vault' AND vault_id = $1",
                           pqxx::params{row.vault_id})
                : txn.exec("SELECT " + d::requestColumns() + " FROM cloud_storage_request WHERE state = 'pending' AND "
                           "kind = 'new_vaults'");
        if (!existing.empty()) return {d::requestOf(existing[0]), false};
        const auto inserted = txn.exec(
            "INSERT INTO cloud_storage_request (kind, vault_id, vault_uid, requested_by_id, requested_by, requested_at, "
            "expires_at, account_key_generation, account_key_fingerprint) VALUES ($1, $2, $3, $4, $5, to_timestamp($6), "
            "to_timestamp($7), $8, $9) RETURNING " + d::requestColumns(),
            pqxx::params{row.kind, row.vault_id, row.vault_uid, row.requested_by_id, row.requested_by,
                         static_cast<int64_t>(row.requested_at), static_cast<int64_t>(row.expires_at),
                         static_cast<int64_t>(row.account_key_generation), row.account_key_fingerprint});
        return {d::requestOf(inserted[0]), true};
    });
}

std::optional<StorageRequestRow> CloudStorage::request(const uint64_t id) {
    namespace d = cloud_storage_detail;
    return Transactions::read("cloud::CloudStorage::request", [&](pqxx::transaction_base& txn) -> std::optional<StorageRequestRow> {
        const auto r = txn.exec("SELECT " + d::requestColumns() + " FROM cloud_storage_request WHERE id = $1",
                                pqxx::params{static_cast<int64_t>(id)});
        if (r.empty()) return std::nullopt;
        return d::requestOf(r[0]);
    });
}

std::vector<StorageRequestRow> CloudStorage::pendingRequests() {
    namespace d = cloud_storage_detail;
    return Transactions::read("cloud::CloudStorage::pendingRequests", [&](pqxx::transaction_base& txn) {
        std::vector<StorageRequestRow> out;
        for (const auto r : txn.exec("SELECT " + d::requestColumns() + " FROM cloud_storage_request WHERE state = "
                                     "'pending' ORDER BY id"))
            out.push_back(d::requestOf(r));
        return out;
    });
}

bool CloudStorage::approveRequest(const StorageRequestRow& request, const std::string& resolvedBy,
                                  const NewVaultsConsent& consent) {
    namespace d = cloud_storage_detail;
    return Transactions::exec("cloud::CloudStorage::approveRequest", [&](pqxx::work& txn) {
        if (!d::resolveRequest(txn, request.id, "approved", resolvedBy, consent.at, std::nullopt)) return false;
        if (request.kind == "new_vaults") {
            d::setNewVaults(txn, true, consent);
        } else if (txn.exec("UPDATE vault_cloud_storage SET switch = 'on', switch_by = $3, switch_at = to_timestamp($4), "
                            "next_attempt_at = NULL, updated_at = now() WHERE vault_id = $1 AND vault_uid = $2 "
                            "AND state NOT IN ('moved', 'ejected')",
                            pqxx::params{request.vault_id, request.vault_uid, consent.by, static_cast<int64_t>(consent.at)})
                       .affected_rows() != 1) {
            throw ops::Conflict("the request's vault is no longer eligible for managed storage");
        }
        return true;
    });
}

bool CloudStorage::resolveRequest(const uint64_t id, const std::string& state, const std::string& by, const std::time_t at,
                                  const std::optional<std::string>& reason) {
    return Transactions::exec("cloud::CloudStorage::resolveRequest", [&](pqxx::work& txn) {
        return cloud_storage_detail::resolveRequest(txn, id, state, by, at, reason);
    });
}

std::vector<StorageRequestRow> CloudStorage::expireRequests(const std::time_t now) {
    namespace d = cloud_storage_detail;
    return Transactions::exec("cloud::CloudStorage::expireRequests", [&](pqxx::work& txn) {
        std::vector<StorageRequestRow> out;
        for (const auto r : txn.exec("UPDATE cloud_storage_request SET state = 'expired', resolved_by = 'system:expiry', "
                                     "resolved_at = to_timestamp($1), reason = 'expired' WHERE state = 'pending' AND "
                                     "expires_at <= to_timestamp($1) RETURNING " + d::requestColumns(),
                                     pqxx::params{static_cast<int64_t>(now)}))
            out.push_back(d::requestOf(r));
        return out;
    });
}

std::vector<StorageRequestRow> CloudStorage::voidRequests(const std::optional<std::string>& fingerprint,
                                                          const std::time_t now, const std::string& reason) {
    namespace d = cloud_storage_detail;
    return Transactions::exec("cloud::CloudStorage::voidRequests", [&](pqxx::work& txn) {
        std::vector<StorageRequestRow> out;
        for (const auto r : txn.exec("UPDATE cloud_storage_request SET state = 'void', resolved_by = 'system:cloud', "
                                     "resolved_at = to_timestamp($1), reason = $3 WHERE state = 'pending' AND ($2::text "
                                     "IS NULL OR account_key_fingerprint <> $2::text) RETURNING " + d::requestColumns(),
                                     pqxx::params{static_cast<int64_t>(now), fingerprint, reason.substr(0, 200)}))
            out.push_back(d::requestOf(r));
        return out;
    });
}

void CloudStorage::pruneRequests(const std::time_t before) {
    Transactions::exec("cloud::CloudStorage::pruneRequests", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM cloud_storage_request WHERE state <> 'pending' AND resolved_at < to_timestamp($1)",
                 pqxx::params{static_cast<int64_t>(before)});
    });
}

std::vector<VaultStorageRow> CloudStorage::list() {
    namespace d = cloud_storage_detail;
    return Transactions::read("cloud::CloudStorage::list", [&](pqxx::transaction_base& txn) {
        std::vector<VaultStorageRow> out;
        for (const auto r : txn.exec("SELECT " + d::vaultColumns() + " FROM vault_cloud_storage ORDER BY vault_id"))
            out.push_back(d::rowOf(r));
        return out;
    });
}

std::optional<VaultStorageRow> CloudStorage::get(const uint32_t vaultId) {
    namespace d = cloud_storage_detail;
    return Transactions::read("cloud::CloudStorage::get", [&](pqxx::transaction_base& txn) -> std::optional<VaultStorageRow> {
        const auto res = txn.exec("SELECT " + d::vaultColumns() + " FROM vault_cloud_storage WHERE vault_id = $1",
                                  pqxx::params{vaultId});
        if (res.empty()) return std::nullopt;
        return d::rowOf(res[0]);
    });
}

bool CloudStorage::insert(const VaultStorageRow& row) {
    return Transactions::exec("cloud::CloudStorage::insert", [&](pqxx::work& txn) {
        return txn.exec("INSERT INTO vault_cloud_storage (vault_id, vault_uid, switch, switch_by, state, retention_days) "
                        "VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (vault_id) DO NOTHING",
                        pqxx::params{row.vault_id, row.vault_uid, row.switch_state, row.switch_by, row.state,
                                     row.retention_days})
                   .affected_rows() == 1;
    });
}

void CloudStorage::update(const VaultStorageRow& r) {
    namespace d = cloud_storage_detail;
    Transactions::exec("cloud::CloudStorage::update", [&](pqxx::work& txn) {
        txn.exec("UPDATE vault_cloud_storage SET switch = $2, switch_by = $3, switch_at = to_timestamp($4), state = $5, "
                 "reason = $6, bucket = $7, bucket_id = $8, s3_endpoint = $9, region = $10, api_key_id = $11, key_id = $12, "
                 "key_state = $13, key_access = $14, retention_days = $15, retention_sent = $16, label_generation = $17, "
                 "enrolled_version = $18, enroll_behind_since = to_timestamp($19), attempts = $20, next_attempt_at = "
                 "to_timestamp($21), last_error = $22, registered_at = to_timestamp($23), ready_at = to_timestamp($24), "
                 "active_at = to_timestamp($25), moved_at = to_timestamp($26), ejected_at = to_timestamp($27), ended_at = "
                 "to_timestamp($28), updated_at = now() WHERE vault_id = $1",
                 pqxx::params{r.vault_id, r.switch_state, r.switch_by, static_cast<int64_t>(r.switch_at), r.state, r.reason,
                              r.bucket, r.bucket_id, r.s3_endpoint, r.region, r.api_key_id, r.key_id, r.key_state,
                              r.key_access, r.retention_days, r.retention_sent, r.label_generation, r.enrolled_version,
                              d::t(r.enroll_behind_since), r.attempts, d::t(r.next_attempt_at),
                              r.last_error ? std::optional(r.last_error->substr(0, 1000)) : std::nullopt,
                              d::t(r.registered_at), d::t(r.ready_at), d::t(r.active_at), d::t(r.moved_at),
                              d::t(r.ejected_at), d::t(r.ended_at)});
    });
}

void CloudStorage::remove(const uint32_t vaultId) {
    Transactions::exec("cloud::CloudStorage::remove", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM vault_cloud_storage WHERE vault_id = $1", pqxx::params{vaultId});
    });
}

std::vector<CloudStorage::Candidate> CloudStorage::candidates() {
    return Transactions::read("cloud::CloudStorage::candidates", [&](pqxx::transaction_base& txn) {
        std::vector<Candidate> out;
        for (const auto r : txn.exec("SELECT v.id, v.uid::text, v.type, EXTRACT(EPOCH FROM v.created_at)::BIGINT, "
                                     "COALESCE(v.created_at > (SELECT enabled_at FROM cloud_storage_account), FALSE) FROM vault v "
                                     // An opaque vault (migration 184) has no upstream of its own to move.
                                     "WHERE v.deleted_at IS NULL AND v.uid IS NOT NULL AND v.type <> 'opaque' "
                                     "AND NOT EXISTS (SELECT 1 FROM "
                                     "vault_cloud_storage c WHERE c.vault_id = v.id) ORDER BY v.id")) {
            const auto uid = crypto::id::fromUuid(r[1].as<std::string>());
            out.push_back({.vault_id = r[0].as<uint32_t>(), .vault_uid = vl::keykit::toBase32(uid),
                           .type = r[2].as<std::string>(), .created_at = static_cast<std::time_t>(r[3].as<int64_t>()),
                           .after_enabled = r[4].as<bool>()});
        }
        return out;
    });
}

bool CloudStorage::hasContent(const uint32_t vaultId) {
    return Transactions::read("cloud::CloudStorage::hasContent", [&](pqxx::transaction_base& txn) {
        return !txn.exec("SELECT 1 FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id WHERE e.vault_id = $1 AND "
                         "f.encryption_iv <> '' LIMIT 1",
                         pqxx::params{vaultId})
                    .empty();
    });
}

uint64_t CloudStorage::contentBytes(const uint32_t vaultId) {
    return Transactions::read("cloud::CloudStorage::contentBytes", [&](pqxx::transaction_base& txn) {
        return txn.exec("SELECT COALESCE(SUM(f.size_bytes), 0)::BIGINT FROM files f JOIN fs_entry e ON e.id = f.fs_entry_id "
                        "WHERE e.vault_id = $1 AND f.encryption_iv <> ''",
                        pqxx::params{vaultId})
            .one_field_ref()
            .as<uint64_t>();
    });
}

bool CloudStorage::anyManaged() {
    namespace d = cloud_storage_detail;
    return Transactions::read("cloud::CloudStorage::anyManaged", [&](pqxx::transaction_base& txn) {
        return !txn.exec(std::string("SELECT 1 FROM vault_cloud_storage WHERE state IN ") + d::kManagedStates + " LIMIT 1")
                    .empty();
    });
}

bool CloudStorage::managed(const uint32_t vaultId) {
    namespace d = cloud_storage_detail;
    return Transactions::read("cloud::CloudStorage::managed", [&](pqxx::transaction_base& txn) {
        return !txn.exec(std::string("SELECT 1 FROM vault_cloud_storage WHERE vault_id = $1 AND state IN ") + d::kManagedStates,
                         pqxx::params{vaultId})
                    .empty();
    });
}

void CloudStorage::markKeyCloud(const uint32_t apiKeyId, const std::string& access) {
    Transactions::exec("cloud::CloudStorage::markKeyCloud", [&](pqxx::work& txn) {
        txn.exec("UPDATE api_keys SET origin = 'cloud', cloud_access = $2 WHERE id = $1", pqxx::params{apiKeyId, access});
    });
}

bool CloudStorage::eject(const uint32_t vaultId) {
    return Transactions::exec("cloud::CloudStorage::eject", [&](pqxx::work& txn) {
        const auto row = txn.exec("SELECT api_key_id, state FROM vault_cloud_storage WHERE vault_id = $1 FOR UPDATE",
                                  pqxx::params{vaultId});
        if (row.empty() || row[0][1].as<std::string>() == "ejected") return false;
        if (!row[0][0].is_null())
            txn.exec("UPDATE api_keys SET origin = 'customer', cloud_access = NULL WHERE id = $1",
                     pqxx::params{row[0][0].as<uint32_t>()});
        txn.exec("UPDATE vault_cloud_storage SET state = 'ejected', reason = NULL, key_state = 'none', key_access = NULL, "
                 "ejected_at = now(), last_error = NULL, updated_at = now() WHERE vault_id = $1",
                 pqxx::params{vaultId});
        return true;
    });
}

void CloudStorage::bindManagedBucket(const uint32_t vaultId, const std::string& provider, const std::string& accountRef,
                                     const std::string& bucket, const std::optional<std::string>& region,
                                     const uint32_t apiKeyId, const uint32_t retentionDays) {
    Transactions::exec("cloud::CloudStorage::bindManagedBucket", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO upstream_bucket (provider, account_ref, bucket, region, vault_id, last_seen_api_key_id, "
                 "versioning_status, noncurrent_retention_mode, noncurrent_retention_days, noncurrent_retention_set_at) "
                 "VALUES ($1, $2, $3, $4, $5, $6, 'enabled', 'days', $7, now()) ON CONFLICT (provider, account_ref, bucket) "
                 "DO UPDATE SET vault_id = EXCLUDED.vault_id, last_seen_api_key_id = EXCLUDED.last_seen_api_key_id, "
                 "versioning_status = 'enabled', noncurrent_retention_mode = CASE WHEN "
                 "upstream_bucket.noncurrent_retention_mode = 'unset' THEN 'days' ELSE upstream_bucket.noncurrent_retention_mode "
                 "END, noncurrent_retention_days = CASE WHEN upstream_bucket.noncurrent_retention_mode = 'unset' THEN "
                 "EXCLUDED.noncurrent_retention_days ELSE upstream_bucket.noncurrent_retention_days END, updated_at = now()",
                 pqxx::params{provider, accountRef, bucket, region, vaultId, apiKeyId, static_cast<int>(retentionDays)});
        txn.exec("INSERT INTO vault_recovery_policy (vault_id, mode) VALUES ($1, 'provider_versioning') ON CONFLICT "
                 "(vault_id) DO UPDATE SET mode = 'provider_versioning', updated_at = now()",
                 pqxx::params{vaultId});
    });
}

std::optional<uint32_t> CloudStorage::desiredRetention(const uint32_t vaultId) {
    return Transactions::read("cloud::CloudStorage::desiredRetention", [&](pqxx::transaction_base& txn) -> std::optional<uint32_t> {
        const auto r = txn.exec("SELECT noncurrent_retention_mode, noncurrent_retention_days FROM upstream_bucket WHERE "
                                "vault_id = $1 ORDER BY updated_at DESC LIMIT 1",
                                pqxx::params{vaultId});
        if (r.empty()) return std::nullopt;
        const auto mode = r[0][0].as<std::string>();
        if (mode == "indefinite") return 36500u;
        if (mode == "days" && !r[0][1].is_null()) return r[0][1].as<uint32_t>();
        return std::nullopt;
    });
}

std::optional<uint32_t> CloudStorage::ownerOf(const uint32_t vaultId) {
    return Transactions::read("cloud::CloudStorage::ownerOf", [&](pqxx::transaction_base& txn) -> std::optional<uint32_t> {
        const auto r = txn.exec("SELECT owner_id FROM vault WHERE id = $1", pqxx::params{vaultId});
        if (r.empty() || r[0][0].is_null()) return std::nullopt;
        return r[0][0].as<uint32_t>();
    });
}

}
