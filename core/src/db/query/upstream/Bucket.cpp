#include "db/query/upstream/Bucket.hpp"

#include "db/Rows.hpp"
#include "db/Transactions.hpp"

#include <pqxx/result>

#include <ctime>
#include <stdexcept>

namespace vh::db::query::upstream {

namespace {

namespace bmodel = storage::upstream::model;

const std::string& requireAccount(const storage::upstream::BucketIdentity& id) {
    if (!id.account_ref || id.account_ref->empty())
        throw std::invalid_argument("upstream bucket identity has no resolved account for '" + id.bucket + "'");
    if (id.provider.empty() || id.bucket.empty()) throw std::invalid_argument("upstream bucket identity is incomplete");
    return *id.account_ref;
}

std::optional<BucketModel> firstRow(const pqxx::result& res) {
    if (res.empty()) return std::nullopt;
    return BucketModel(res.one_row_ref());
}

bool busy(const BucketModel& b, const std::string& token) {
    // A cleanup in progress is as much in flight as a provisioning attempt: nothing may adopt or claim the bucket
    // while it is being emptied.
    const bool inFlight = b.provisioning_state == bmodel::ProvisioningState::Creating ||
                          b.provisioning_state == bmodel::ProvisioningState::Configuring ||
                          b.provisioning_state == bmodel::ProvisioningState::Deleting;
    if (!inFlight || b.operation_token == token) return false;
    const auto age = std::time(nullptr) - b.updated_at;
    return age < std::chrono::duration_cast<std::chrono::seconds>(Bucket::kStaleProvisioning).count();
}

}

std::optional<BucketModel> Bucket::get(const int64_t id) {
    return Transactions::exec("upstream::Bucket::get", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_get"}, pqxx::params{id});
        return firstRow(res);
    });
}

std::optional<BucketModel> Bucket::getByIdentity(const std::string& provider, const std::string& accountRef,
                                                 const std::string& bucket) {
    return Transactions::exec("upstream::Bucket::getByIdentity", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_get_by_identity"},
                                  pqxx::params{provider, accountRef, bucket});
        return firstRow(res);
    });
}

std::optional<BucketModel> Bucket::getForVault(const uint32_t vaultId) {
    return Transactions::exec("upstream::Bucket::getForVault", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_get_for_vault"}, pqxx::params{vaultId});
        return firstRow(res);
    });
}

std::vector<BucketModel> Bucket::listForAccount(const std::string& provider, const std::string& accountRef) {
    return Transactions::exec("upstream::Bucket::listForAccount", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_list_for_account"}, pqxx::params{provider, accountRef});
        return rowsAs<BucketModel>(res);
    });
}

std::vector<BucketModel> Bucket::findProtectedByName(const std::string& provider, const std::string& bucket) {
    return Transactions::exec("upstream::Bucket::findProtectedByName", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_find_protected_by_name"}, pqxx::params{provider, bucket});
        return rowsAs<BucketModel>(res);
    });
}

void Bucket::recordSeen(const std::string& provider, const std::string& accountRef, const std::optional<uint32_t> apiKeyId,
                        const std::vector<SeenBucket>& buckets) {
    if (buckets.empty()) return;
    if (provider.empty() || accountRef.empty()) throw std::invalid_argument("recordSeen needs a provider and account");
    Transactions::exec("upstream::Bucket::recordSeen", [&](pqxx::work& txn) {
        for (const auto& b : buckets) {
            if (b.bucket.empty()) continue;
            txn.exec(pqxx::prepped{"upstream_bucket_record_seen"},
                     pqxx::params{provider, accountRef, b.bucket, b.region, apiKeyId});
        }
    });
}

std::optional<ClaimOutcome> Bucket::claimForCreate(const storage::upstream::BucketIdentity& id,
                                                   const std::optional<std::string>& region,
                                                   const std::optional<uint32_t> apiKeyId,
                                                   const std::string& operationToken) {
    const auto& account = requireAccount(id);
    if (operationToken.empty()) throw std::invalid_argument("claimForCreate needs an operation token");
    return Transactions::exec("upstream::Bucket::claimForCreate", [&](pqxx::work& txn) -> std::optional<ClaimOutcome> {
        const auto inserted = txn.exec(pqxx::prepped{"upstream_bucket_claim_insert"},
                                       pqxx::params{id.provider, account, id.bucket, region, operationToken, apiKeyId});
        if (!inserted.empty()) return ClaimOutcome{.bucket = BucketModel(inserted.one_row_ref()), .reclaimed = false};

        const double staleSeconds = std::chrono::duration<double>(kStaleProvisioning).count();
        const auto retried = txn.exec(pqxx::prepped{"upstream_bucket_claim_retry"},
                                      pqxx::params{id.provider, account, id.bucket, operationToken, region, apiKeyId,
                                                   staleSeconds});
        if (!retried.empty()) return ClaimOutcome{.bucket = BucketModel(retried.one_row_ref()), .reclaimed = true};
        return std::nullopt;
    });
}

bool Bucket::releaseClaim(const int64_t id, const std::string& operationToken) {
    return Transactions::exec("upstream::Bucket::releaseClaim", [&](pqxx::work& txn) {
        const auto res = txn.exec(
            "DELETE FROM upstream_bucket WHERE id = $1 AND operation_token = $2 AND vault_id IS NULL "
            "AND NOT is_protected AND provisioning_state = 'creating' RETURNING id",
            pqxx::params{id, operationToken});
        return !res.empty();
    });
}

AdoptOutcome Bucket::upsertAdopted(const storage::upstream::BucketIdentity& id, const std::optional<std::string>& region,
                                   const std::optional<uint32_t> apiKeyId, const std::string& operationToken) {
    const auto& account = requireAccount(id);
    if (operationToken.empty()) throw std::invalid_argument("upsertAdopted needs an operation token");
    return Transactions::exec("upstream::Bucket::upsertAdopted", [&](pqxx::work& txn) -> AdoptOutcome {
        const auto locked = txn.exec(pqxx::prepped{"upstream_bucket_lock_by_identity"},
                                     pqxx::params{id.provider, account, id.bucket});
        if (locked.empty()) {
            const auto inserted = txn.exec(pqxx::prepped{"upstream_bucket_insert_adopted"},
                                           pqxx::params{id.provider, account, id.bucket, region, operationToken, apiKeyId});
            return {.result = AdoptResult::Adopted, .bucket = BucketModel(inserted.one_row_ref())};
        }

        const BucketModel current(locked.one_row_ref());
        if (current.is_protected) return {.result = AdoptResult::Protected, .bucket = current};
        if (current.vault_id) return {.result = AdoptResult::BoundElsewhere, .bucket = current};
        if (busy(current, operationToken)) return {.result = AdoptResult::Busy, .bucket = current};

        const auto taken = txn.exec(pqxx::prepped{"upstream_bucket_take_for_adoption"},
                                    pqxx::params{current.id, operationToken, region, apiKeyId});
        return {.result = AdoptResult::Adopted, .bucket = BucketModel(taken.one_row_ref())};
    });
}

bool Bucket::setProvisioningState(const int64_t id, const bmodel::ProvisioningState state,
                                  const std::optional<std::string>& expectedToken,
                                  const std::optional<std::string>& lastError) {
    return Transactions::exec("upstream::Bucket::setProvisioningState", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_set_provisioning_state"},
                                  pqxx::params{id, bmodel::to_string(state), expectedToken, lastError});
        return !res.empty();
    });
}

void Bucket::bindVault(const int64_t id, const uint32_t vaultId, const bmodel::Ownership ownership) {
    Transactions::exec("upstream::Bucket::bindVault", [&](pqxx::work& txn) {
        txn.exec(pqxx::prepped{"upstream_bucket_bind_vault"}, pqxx::params{id, vaultId, bmodel::to_string(ownership)});
    });
}

void Bucket::unbindVault(const int64_t id) {
    Transactions::exec("upstream::Bucket::unbindVault", [&](pqxx::work& txn) {
        txn.exec(pqxx::prepped{"upstream_bucket_unbind_vault"}, pqxx::params{id});
    });
}

bool Bucket::setOwnership(const int64_t id, const bmodel::Ownership ownership, const bmodel::ProvisioningState state,
                          const std::optional<std::string>& expectedToken) {
    return Transactions::exec("upstream::Bucket::setOwnership", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_set_ownership"},
                                  pqxx::params{id, bmodel::to_string(ownership), bmodel::to_string(state), expectedToken});
        return !res.empty();
    });
}

bool Bucket::confirmCreated(const int64_t id, const std::string& operationToken) {
    return Transactions::exec("upstream::Bucket::confirmCreated", [&](pqxx::work& txn) {
        return !txn.exec(pqxx::prepped{"upstream_bucket_confirm_created"}, pqxx::params{id, operationToken}).empty();
    });
}

bool Bucket::disown(const int64_t id, const std::string& operationToken, const bmodel::ProvisioningState state,
                    const std::optional<std::string>& lastError) {
    return Transactions::exec("upstream::Bucket::disown", [&](pqxx::work& txn) {
        return !txn.exec(pqxx::prepped{"upstream_bucket_disown"},
                         pqxx::params{id, operationToken, bmodel::to_string(state), lastError}).empty();
    });
}

std::optional<BucketModel> Bucket::beginCleanup(const int64_t id, const std::string& operationToken) {
    if (operationToken.empty()) throw std::invalid_argument("beginCleanup needs an operation token");
    return Transactions::exec("upstream::Bucket::beginCleanup", [&](pqxx::work& txn) {
        const double staleSeconds = std::chrono::duration<double>(kStaleProvisioning).count();
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_begin_cleanup"}, pqxx::params{id, operationToken, staleSeconds});
        return firstRow(res);
    });
}

bool Bucket::heartbeat(const int64_t id, const std::string& operationToken) {
    return Transactions::exec("upstream::Bucket::heartbeat", [&](pqxx::work& txn) {
        return !txn.exec(pqxx::prepped{"upstream_bucket_heartbeat"}, pqxx::params{id, operationToken}).empty();
    });
}

void Bucket::setRegion(const int64_t id, const std::string& region) {
    Transactions::exec("upstream::Bucket::setRegion", [&](pqxx::work& txn) {
        txn.exec(pqxx::prepped{"upstream_bucket_set_region"}, pqxx::params{id, region});
    });
}

BucketModel Bucket::protect(const storage::upstream::BucketIdentity& id, const std::optional<std::string>& region,
                            const std::optional<uint32_t> userId, const std::optional<std::string>& userName,
                            const std::string& reason) {
    const auto& account = requireAccount(id);
    return Transactions::exec("upstream::Bucket::protect", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_protect"},
                                  pqxx::params{id.provider, account, id.bucket, region, userId, userName, reason});
        return BucketModel(res.one_row_ref());
    });
}

std::optional<BucketModel> Bucket::unprotect(const storage::upstream::BucketIdentity& id) {
    const auto& account = requireAccount(id);
    return Transactions::exec("upstream::Bucket::unprotect", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_unprotect"}, pqxx::params{id.provider, account, id.bucket});
        return firstRow(res);
    });
}

std::vector<BucketModel> Bucket::listStaleProvisioning(const std::chrono::seconds olderThan) {
    return Transactions::exec("upstream::Bucket::listStaleProvisioning", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_list_stale_provisioning"},
                                  pqxx::params{static_cast<double>(olderThan.count())});
        return rowsAs<BucketModel>(res);
    });
}

// ---- provider versioning ------------------------------------------------------------------------------------------

std::optional<BucketVersioning> Bucket::getVersioning(const int64_t id) {
    return Transactions::exec("upstream::Bucket::getVersioning", [&](pqxx::work& txn) -> std::optional<BucketVersioning> {
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_versioning_get"}, pqxx::params{id});
        if (res.empty()) return std::nullopt;
        const auto row = res.one_row_ref();
        const auto epoch = [&](const char* col) -> std::optional<std::time_t> {
            if (row[col].is_null()) return std::nullopt;
            return static_cast<std::time_t>(row[col].as<int64_t>());
        };
        BucketVersioning v;
        v.bucket_id = id;
        if (!row["versioning_status"].is_null()) v.status = row["versioning_status"].as<std::string>();
        v.checked_at = epoch("checked_at");
        v.enabled_at = epoch("enabled_at");
        if (!row["versioning_enabled_by"].is_null()) v.enabled_by = row["versioning_enabled_by"].as<uint32_t>();
        v.enabled_by_vaulthalla = row["versioning_enabled_by_vaulthalla"].as<bool>();
        v.settles_at = epoch("settles_at");
        if (!row["versioning_mfa_delete"].is_null()) v.mfa_delete = row["versioning_mfa_delete"].as<bool>();
        if (!row["object_lock_enabled"].is_null()) v.object_lock = row["object_lock_enabled"].as<bool>();
        v.retention_mode = row["noncurrent_retention_mode"].as<std::string>();
        if (!row["noncurrent_retention_days"].is_null())
            v.retention_days = row["noncurrent_retention_days"].as<unsigned int>();
        v.retention_set_at = epoch("retention_set_at");
        if (!row["noncurrent_retention_set_by"].is_null())
            v.retention_set_by = row["noncurrent_retention_set_by"].as<uint32_t>();
        if (!row["multipart_cleanup_applied_days"].is_null())
            v.multipart_cleanup_applied_days = row["multipart_cleanup_applied_days"].as<unsigned int>();
        v.multipart_cleanup_attempted_at = epoch("multipart_cleanup_attempted_at");
        if (!row["multipart_cleanup_error"].is_null()) v.multipart_cleanup_error = row["multipart_cleanup_error"].as<std::string>();
        return v;
    });
}

void Bucket::recordVersioningCheck(const int64_t id, const std::string& status, const std::optional<bool> mfaDelete,
                                   const std::optional<bool> objectLock) {
    Transactions::exec("upstream::Bucket::recordVersioningCheck", [&](pqxx::work& txn) {
        txn.exec(pqxx::prepped{"upstream_bucket_versioning_check"}, pqxx::params{id, status, mfaDelete, objectLock});
    });
}

void Bucket::recordVersioningEnabled(const int64_t id, const std::optional<uint32_t> userId, const bool byVaulthalla,
                                     const std::time_t settlesAt) {
    Transactions::exec("upstream::Bucket::recordVersioningEnabled", [&](pqxx::work& txn) {
        txn.exec(pqxx::prepped{"upstream_bucket_versioning_enabled"},
                 pqxx::params{id, userId, byVaulthalla, static_cast<double>(settlesAt)});
    });
}

void Bucket::recordRetention(const int64_t id, const std::string& mode, const std::optional<unsigned int> days,
                             const std::optional<uint32_t> userId) {
    if (mode != "unset" && mode != "days" && mode != "indefinite" && mode != "latest")
        throw std::invalid_argument("noncurrent retention mode must be unset, days, indefinite or latest");
    if ((mode == "days") != days.has_value())
        throw std::invalid_argument("noncurrent retention days go with mode 'days' only");
    Transactions::exec("upstream::Bucket::recordRetention", [&](pqxx::work& txn) {
        txn.exec(pqxx::prepped{"upstream_bucket_retention_set"},
                 pqxx::params{id, mode, days ? std::make_optional(static_cast<int>(*days)) : std::nullopt, userId});
    });
}

// ---- unfinished multipart upload cleanup (#537) ----

void Bucket::recordMultipartCleanupApplied(const int64_t id, const unsigned int days) {
    Transactions::exec("upstream::Bucket::recordMultipartCleanupApplied", [&](pqxx::work& txn) {
        txn.exec(pqxx::prepped{"upstream_bucket_multipart_cleanup_applied"}, pqxx::params{id, static_cast<int>(days)});
    });
}

void Bucket::recordMultipartCleanupFailed(const int64_t id, const std::string& error) {
    Transactions::exec("upstream::Bucket::recordMultipartCleanupFailed", [&](pqxx::work& txn) {
        txn.exec(pqxx::prepped{"upstream_bucket_multipart_cleanup_failed"}, pqxx::params{id, error});
    });
}

void Bucket::clearMultipartCleanup(const int64_t id) {
    Transactions::exec("upstream::Bucket::clearMultipartCleanup", [&](pqxx::work& txn) {
        txn.exec(pqxx::prepped{"upstream_bucket_multipart_cleanup_clear"}, pqxx::params{id});
    });
}

std::vector<MultipartCleanupCandidate> Bucket::listMultipartCleanupCandidates(const unsigned int defaultDays) {
    return Transactions::read("upstream::Bucket::listMultipartCleanupCandidates", [&](pqxx::transaction_base& txn) {
        const auto res = txn.exec(pqxx::prepped{"upstream_bucket_multipart_cleanup_candidates"},
                                  pqxx::params{static_cast<int>(defaultDays)});
        return mapRows(res, [](const pqxx::row_ref r) {
            MultipartCleanupCandidate c;
            c.bucket_id = r["id"].as<int64_t>();
            c.vault_id = r["vault_id"].as<uint32_t>();
            c.configured_days = r["configured_days"].as<unsigned int>();
            if (!r["multipart_cleanup_applied_days"].is_null())
                c.applied_days = r["multipart_cleanup_applied_days"].as<unsigned int>();
            if (!r["attempted_at"].is_null()) c.attempted_at = static_cast<std::time_t>(r["attempted_at"].as<int64_t>());
            if (!r["multipart_cleanup_error"].is_null()) c.error = r["multipart_cleanup_error"].as<std::string>();
            return c;
        });
    });
}

}
