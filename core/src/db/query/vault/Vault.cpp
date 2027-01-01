#include "db/query/vault/Vault.hpp"
#include "db/query/vault/Remote.hpp"
#include "db/Transactions.hpp"
#include "vault/model/Vault.hpp"
#include "vault/model/S3Vault.hpp"
#include "sync/model/LocalPolicy.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "db/encoding/u8.hpp"
#include "crypto/id/ObjectUid.hpp"
#include "vault/opaque/Gate.hpp"

#include <paths.h>

namespace vh::db::query::vault {

using vh::db::encoding::to_utf8_string;
using vh::db::model::ListQueryParams;
using vh::sync::model::LocalPolicy;
using vh::sync::model::RemotePolicy;

namespace {
    // vault.type of an opaque vault (migration 184): never loaded as a vault::model::Vault, left out of every listing.
    constexpr const char* kOpaqueType = "opaque";

    void append_s3_budget(pqxx::params& params, const vh::storage::s3::S3RequestBudget& budget) {
        params.append(budget.max_list_requests);
        params.append(budget.max_head_requests);
        params.append(budget.max_get_requests);
        params.append(budget.max_put_requests);
        params.append(budget.max_copy_requests);
        params.append(budget.max_delete_requests);
        params.append(budget.max_downloaded_bytes);
    }

    void append_remote_index_age(pqxx::params& params, const std::shared_ptr<RemotePolicy>& sync) {
        if (sync->max_remote_index_age) params.append(sync->max_remote_index_age->count());
        else params.append(std::optional<int64_t>{});
    }

    void append_list_every(pqxx::params& params, const std::shared_ptr<RemotePolicy>& sync) {
        params.append(sync->list_every ? std::make_optional<int64_t>(sync->list_every->count()) : std::nullopt);
    }

    std::optional<std::string> optionalNonEmpty(const std::string& value) {
        if (value.empty()) return std::nullopt;
        return value;
    }

    void validateExternalNames(
        pqxx::work& txn,
        const vh::vault::model::Vault& vault,
        const bool exists) {
        if (!vault.slug.empty()) vh::vault::model::requireValidVaultSlug(vault.slug);
        if (vault.fuse_name) vh::vault::model::requireValidFuseName(*vault.fuse_name);

        if (vault.slug.empty() && exists)
            throw std::invalid_argument("vault.slug cannot be empty on update.");

        if (vault.slug.empty()) return;

        const auto slugOwner = txn.exec(
            "SELECT id FROM vault WHERE slug = $1 AND id <> $2 LIMIT 1",
            pqxx::params{vault.slug, vault.id});
        if (!slugOwner.empty())
            throw std::invalid_argument("vault.slug '" + vault.slug + "' is already in use.");

        const auto effectiveFuseName = vault.effectiveFuseName();
        if (effectiveFuseName.empty())
            throw std::invalid_argument("effective FUSE name cannot be empty.");

        const auto fuseOwner = txn.exec(
            "SELECT id FROM vault WHERE COALESCE(fuse_name, slug) = $1 AND id <> $2 LIMIT 1",
            pqxx::params{effectiveFuseName, vault.id});
        if (!fuseOwner.empty())
            throw std::invalid_argument("effective FUSE name '" + effectiveFuseName + "' is already in use.");
    }

    // The storage layout to store (spec 01 §4.6). It follows encrypt_upstream and is never taken from a request:
    //  - a new vault gets transparent or, when it encrypts upstream, opaque_v1 (since the restore drill passed, #371;
    //    vault::model::layoutForNewVault; a test may still ask for opaque_v1 explicitly, never without encryption);
    //  - an existing vault keeps its layout while encrypt_upstream stays; flipping encrypt_upstream moves between
    //    transparent and path_v0, and is refused for an opaque_v1 vault (converting it is the layout migration's job).
    vh::vault::model::StorageLayout resolveStorageLayout(pqxx::work& txn, const unsigned int vaultId, const bool exists,
                                                         const vh::vault::model::S3Vault& s3) {
        using vh::vault::model::StorageLayout;
        const auto stored = exists
            ? txn.exec("SELECT encrypt_upstream, storage_layout FROM s3 WHERE vault_id = $1 FOR UPDATE",
                       pqxx::params{vaultId})
            : pqxx::result{};
        if (stored.empty()) {
            if (s3.storage_layout == StorageLayout::OpaqueV1 && !s3.encrypt_upstream)
                throw std::invalid_argument("the opaque_v1 storage layout requires upstream encryption");
            if (s3.storage_layout == StorageLayout::OpaqueV1) return StorageLayout::OpaqueV1;
            return vh::vault::model::layoutForNewVault(s3.encrypt_upstream);
        }
        const auto row = stored.one_row_ref();
        const auto layout = vh::vault::model::storageLayoutFromString(row["storage_layout"].as<std::string>());
        if (row["encrypt_upstream"].as<bool>() == s3.encrypt_upstream) return layout;
        if (layout == StorageLayout::OpaqueV1)
            throw std::invalid_argument("an opaque_v1 vault always encrypts upstream: its objects are opaque o/<uid> "
                                        "keys sealed under the vault key");
        // The bucket layout migration (#373) re-seals this vault's objects under its key: the setting it runs for
        // can't change underneath it.
        if (!txn.exec("SELECT 1 FROM vault_layout_migration WHERE vault_id = $1 AND state IN ('copying', 'verifying')",
                      pqxx::params{vaultId}).empty())
            throw std::invalid_argument("the vault's bucket layout migration is running; upstream encryption can't "
                                        "change until it has finished");
        return vh::vault::model::layoutFor(s3.encrypt_upstream);
    }

    std::shared_ptr<vh::vault::model::Vault> vaultFromRow(const pqxx::row_ref row) {
        const auto typeStr = row["type"].as<std::string>();
        switch (vh::vault::model::from_string(typeStr)) {
        case vh::vault::model::VaultType::Local: return std::make_shared<vh::vault::model::Vault>(row);
        case vh::vault::model::VaultType::S3: return std::make_shared<vh::vault::model::S3Vault>(row);
        default: throw std::runtime_error("Unsupported VaultType: " + typeStr);
        }
    }

    // The row's vault with the remotes that belong to it.
    std::shared_ptr<vh::vault::model::Vault> loadVault(pqxx::work& txn, const pqxx::row_ref row) {
        auto vault = vaultFromRow(row);
        Remote::load(txn, {vault});
        return vault;
    }
}

unsigned int Vault::upsertVault(const VaultPtr& vault,
                                       const PolicyPtr& sync) {
    const auto exists = vault->id != 0;
    if (!exists && !sync) throw std::invalid_argument("Sync cannot be null on vault creation.");
    if (sync) {
        sync->interval = vh::sync::model::Policy::clampInterval(sync->interval);
        sync->rehash_config();
    }

    return Transactions::exec("Vault::upsertVault", [&](pqxx::work& txn) {
        // An opaque vault is written by vault/opaque/Store.cpp alone: it has no settings, sync or upstream to save.
        if (exists &&
            !txn.exec("SELECT 1 FROM vault WHERE id = $1 AND type = 'opaque'", pqxx::params{vault->id}).empty())
            vh::vault::opaque::raise(vault->id, "change its settings");
        if (exists && vault->slug.empty()) {
            const auto current = txn.exec(
                "SELECT slug FROM vault WHERE id = $1",
                pqxx::params{vault->id});
            if (current.empty()) throw std::runtime_error("Vault not found for ID: " + std::to_string(vault->id));
            vault->slug = current.one_field_ref().as<std::string>();
        }

        validateExternalNames(txn, *vault, exists);

        pqxx::params p{
            vault->name,
            to_string(vault->type),
            vault->description,
            vault->owner_id,
            to_utf8_string(vault->mount_point.u8string()),
            vault->quota,
            vault->is_active,
            optionalNonEmpty(vault->slug),
            vault->fuse_name
        };

        pqxx::result vaultRes;
        if (exists) {
            p.append(vault->id);
            vaultRes = txn.exec(
                R"SQL(
                    UPDATE vault
                    SET
                        name = $1,
                        type = $2,
                        description = $3,
                        owner_id = $4,
                        mount_point = $5,
                        quota = $6,
                        is_active = $7,
                        slug = $8,
                        fuse_name = $9,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = $10
                    RETURNING id, uid
                )SQL",
                p);
        } else {
            // A restore names the vault's existing uid; anything else is a new vault and gets a new one.
            p.append(vh::crypto::id::toUuid(vault->uid.value_or(vh::crypto::id::newObjectUid())));
            vaultRes = txn.exec(pqxx::prepped{"upsert_vault"}, p);
        }
        if (vaultRes.empty() || vaultRes.affected_rows() == 0)
            throw std::runtime_error("Failed to upsert vault: " + vault->name);
        const auto vaultId = vaultRes.one_row_ref()["id"].as<unsigned int>();
        vault->uid = vh::crypto::id::fromUuid(vaultRes.one_row_ref()["uid"].as<std::string>());

        if (!exists) {
            if (vault->type == vh::vault::model::VaultType::Local) {
                const auto fSync = std::static_pointer_cast<LocalPolicy>(sync);
                pqxx::params sync_params{vaultId, fSync->interval.count(), to_string(fSync->conflict_policy)};
                txn.exec(pqxx::prepped{"insert_sync_and_fsync"}, sync_params);
            } else if (vault->type == vh::vault::model::VaultType::S3) {
                const auto s3Vault = std::static_pointer_cast<vh::vault::model::S3Vault>(vault);

                const auto rSync = std::static_pointer_cast<RemotePolicy>(sync);
                pqxx::params sync_params{vaultId, rSync->interval.count(), to_string(rSync->conflict_policy),
                                         to_string(rSync->strategy)};
                append_s3_budget(sync_params, rSync->s3_request_budget);
                append_remote_index_age(sync_params, rSync);
                append_list_every(sync_params, rSync);
                txn.exec(pqxx::prepped{"insert_sync_and_rsync"}, sync_params);
            }
        } else if (sync) {  // exists and sync is provided
            if (vault->type == vh::vault::model::VaultType::Local) {
                const auto fsync = std::static_pointer_cast<LocalPolicy>(sync);
                pqxx::params f{
                    fsync->id,
                    fsync->interval.count(),
                    fsync->enabled,
                    to_string(fsync->conflict_policy)
                };
                txn.exec(pqxx::prepped{"update_sync_and_fsync"}, f);
            } else if (vault->type == vh::vault::model::VaultType::S3) {
                const auto rsync = std::static_pointer_cast<RemotePolicy>(sync);

                pqxx::params r{
                    rsync->id,
                    rsync->interval.count(),
                    rsync->enabled,
                    to_string(rsync->strategy),
                    to_string(rsync->conflict_policy)
                };
                append_s3_budget(r, rsync->s3_request_budget);
                append_remote_index_age(r, rsync);
                append_list_every(r, rsync);
                txn.exec(pqxx::prepped{"update_sync_and_rsync"}, r);
            }
        }

        if (vault->type == vh::vault::model::VaultType::S3) {
            const auto s3Vault = std::static_pointer_cast<vh::vault::model::S3Vault>(vault);
            s3Vault->storage_layout = resolveStorageLayout(txn, vaultId, exists, *s3Vault);
            txn.exec(pqxx::prepped{"upsert_s3_vault"},
                     pqxx::params{vaultId, s3Vault->encrypt_upstream,
                                  std::string(vh::vault::model::to_string(s3Vault->storage_layout))});
            if (s3Vault->remotes.empty()) throw std::invalid_argument("an S3 vault needs an API key and a bucket");
            for (auto& remote : s3Vault->remotes)
                if (remote.id)
                    Remote::update(txn, {.vault_id = vaultId, .id = remote.id}, remote.api_key_id, remote.bucket,
                                   remote.storage_tier_id);
                else
                    remote.id = Remote::bind(txn, vaultId, remote.api_key_id, remote.bucket, remote.storage_tier_id).id;
        }

        txn.commit();

        return vaultId;
    });
}

void Vault::removeVault(const unsigned int vaultId) {
    Transactions::exec("Vault::removeVault", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM vault WHERE id = " + txn.quote(vaultId));
        txn.commit();
    });
}

void Vault::setIdentityCheck(const unsigned int vaultId, const bool required, const bool allowS3, const bool allowShares) {
    Transactions::exec("Vault::setIdentityCheck", [&](pqxx::work& txn) {
        txn.exec("UPDATE vault SET require_identity_check = $2, identity_allow_s3 = $3, identity_allow_shares = $4 "
                 "WHERE id = $1 AND deleted_at IS NULL",
                 pqxx::params{vaultId, required, allowS3, allowShares});
        txn.commit();
    });
}

Vault::VaultPtr Vault::getVault(unsigned int vaultID) {
    return Transactions::exec("Vault::getVault",
                              [vaultID](pqxx::work& txn) -> VaultPtr {
                                  const auto res = txn.exec(pqxx::prepped{"get_vault"}, pqxx::params{vaultID});
                                  if (res.empty()) return nullptr;
                                  const auto row = res.one_row_ref();
                                  const auto typeStr = row["type"].as<std::string>();
                                  // Never a vault::model::Vault: every surface that loads one refuses it here.
                                  if (typeStr == kOpaqueType) vh::vault::opaque::raise(vaultID, "serve it as a vault");

                                  return loadVault(txn, row);
                              });
}

Vault::VaultPtr Vault::getVault(const std::string& name, unsigned int ownerId) {
    return Transactions::exec("Vault::getVaultByName", [&](pqxx::work& txn) -> VaultPtr {
        const auto res = txn.exec(pqxx::prepped{"get_vault_by_name_and_owner"}, pqxx::params{name, ownerId});
        if (res.empty()) return nullptr;

        const auto row = res.one_row_ref();
        const auto typeStr = row["type"].as<std::string>();
        if (typeStr == kOpaqueType) vh::vault::opaque::raise(row["id"].as<unsigned int>(), "serve it as a vault");

        return loadVault(txn, row);
    });
}

namespace {

// Rows of kSelectVault as their dynamic type, optionally of one type, with their remotes.
std::vector<std::shared_ptr<vh::vault::model::Vault>> vaultsFromRows(pqxx::work& txn, const pqxx::result& res,
                                                                      const std::optional<vh::vault::model::VaultType>& type) {
    std::vector<std::shared_ptr<vh::vault::model::Vault>> vaults;
    for (const auto& row : res) {
        if (row["type"].as<std::string>() == kOpaqueType) continue;   // the queries leave them out already
        auto vault = vaultFromRow(row);
        if (!type || vault->type == *type) vaults.push_back(std::move(vault));
    }
    Remote::load(txn, vaults);
    return vaults;
}

}

std::vector<Vault::VaultPtr> Vault::listVaults(const std::optional<vh::vault::model::VaultType>& type, ListQueryParams&& params) {
    return Transactions::exec("Vault::listVaults", [&](pqxx::work& txn) {
        const auto sql = appendPaginationAndFilter(
            std::string(kSelectVault) +
            "WHERE v.deleted_at IS NULL AND v.type <> 'opaque'",
            params, "v.id", "v.name"
        );
        return vaultsFromRows(txn, txn.exec(sql), type);
    });
}

std::vector<Vault::VaultPtr> Vault::listLiveVaults() {
    return Transactions::exec("Vault::listLiveVaults", [&](pqxx::work& txn) {
        return vaultsFromRows(txn, txn.exec(std::string(kSelectVault) +
                                       "WHERE v.deleted_at IS NULL AND v.type <> 'opaque' "
                                       "ORDER BY v.id"),
                              std::nullopt);
    });
}

std::map<std::uint32_t, std::string> Vault::names() {
    return Transactions::exec("Vault::names", [&](pqxx::work& txn) {
        std::map<std::uint32_t, std::string> out;
        for (const auto& row : txn.exec("SELECT v.id, v.name, count(*) OVER (PARTITION BY v.name, v.deleted_at IS NULL) > 1, u.name "
                                        "FROM vault v LEFT JOIN users u ON u.id = v.owner_id")) {
            const auto id = row[0].as<std::uint32_t>();
            auto name = row[1].as<std::string>();
            if (row[2].as<bool>()) name += row[3].is_null() ? " (vault " + std::to_string(id) + ")" : " (" + row[3].as<std::string>() + "'s)";
            out.emplace(id, std::move(name));
        }
        return out;
    });
}

std::vector<Vault::VaultPtr> Vault::listUserVaults(const unsigned int userId, const std::optional<vh::vault::model::VaultType>& type, ListQueryParams&& params) {
    return Transactions::exec("Vault::listUserVaults", [&](pqxx::work& txn) {
        std::string sql;
        if (!type) {
            sql = appendPaginationAndFilter(
            std::string(kSelectVault) +
                "WHERE v.owner_id = " + txn.quote(userId) + " AND v.deleted_at IS NULL AND v.type <> 'opaque'",
                params, "v.id", "v.name"
            );
        } else if (*type == vh::vault::model::VaultType::S3) {
            sql = appendPaginationAndFilter(
            std::string(kSelectVault) +
                "WHERE s.vault_id IS NOT NULL AND v.owner_id = " + txn.quote(userId) + " AND v.type = " + txn.quote(to_string(vh::vault::model::VaultType::S3)) +
                " AND v.deleted_at IS NULL",
                params, "v.id", "v.name"
            );
        } else if (*type == vh::vault::model::VaultType::Local) {
            sql = appendPaginationAndFilter(
            std::string(kSelectVault) +
                "WHERE v.owner_id = " + txn.quote(userId) + " AND v.type = " + txn.quote(to_string(vh::vault::model::VaultType::Local)) +
                " AND v.deleted_at IS NULL",
                params, "v.id", "v.name"
            );
        } else throw std::runtime_error("Unsupported VaultType in listUserVaults(): " + to_string(*type));

        return vaultsFromRows(txn, txn.exec(sql), std::nullopt);
    });
}

bool Vault::localDiskVaultExists() {
    return Transactions::exec("Vault::localDiskVaultExists", [&](pqxx::work& txn) {
        const auto res = txn.exec("SELECT COUNT(*) FROM vault WHERE deleted_at IS NULL AND type = " +
                                  txn.quote(static_cast<int>(vh::vault::model::VaultType::Local)));
        return res[0][0].as<int>() > 0;
    });
}

std::string Vault::getVaultOwnersName(const unsigned int vaultId) {
    return Transactions::exec("Vault::getVaultOwnersName", [&](pqxx::work& txn) {
        const auto row = txn.exec(pqxx::prepped{"get_vault_owners_name"}, pqxx::params{vaultId}).one_row();
        return row["name"].as<std::string>();
    });
}

unsigned int Vault::maxVaultId() {
    return Transactions::exec("Vault::maxVaultId", [](pqxx::work& txn) {
        return txn.exec(pqxx::prepped{"get_max_vault_id"}).one_field_ref().as<unsigned int>();
    });
}

bool Vault::vaultExists(const std::string& name, const unsigned int ownerId) {
    return Transactions::exec("Vault::vaultExists", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"vault_exists"}, pqxx::params{name, ownerId});
        return res.one_field_ref().as<bool>();
    });
}

std::optional<Vault::BucketOwner> Vault::bucketOwner(const unsigned int apiKeyId, const std::string& bucket) {
    return Transactions::exec("Vault::bucketOwner", [&](pqxx::work& txn) -> std::optional<BucketOwner> {
        const auto res = txn.exec(
            "SELECT v.id, v.name, v.deleted_at IS NOT NULL AS deleted FROM vault_remote r JOIN vault v ON v.id = r.vault_id "
            "WHERE r.api_key_id = $1 AND r.bucket = $2",
            pqxx::params{apiKeyId, bucket});
        if (res.empty()) return std::nullopt;
        const auto row = res.one_row_ref();
        return BucketOwner{row["id"].as<unsigned int>(), row["name"].as<std::string>(), row["deleted"].as<bool>()};
    });
}

bool Vault::vaultRootExists(const unsigned int vaultId) {
    return Transactions::exec("Vault::vaultRootExists", [&](pqxx::work& txn) {
        return txn.exec(pqxx::prepped{"vault_root_exists"}, vaultId).one_field_ref().as<bool>();
    });
}

void Vault::updateVaultSync(const PolicyPtr& sync, const vh::vault::model::VaultType& type,
                            const std::function<void(pqxx::work&)>& also) {
    if (!sync) throw std::invalid_argument("Sync cannot be null on vault sync update.");
    sync->interval = vh::sync::model::Policy::clampInterval(sync->interval);
    sync->rehash_config();

    Transactions::exec("Vault::updateVaultSync", [&](pqxx::work& txn) {
        if (type == vh::vault::model::VaultType::Local) {
            const auto fsync = std::static_pointer_cast<LocalPolicy>(sync);
            pqxx::params p{fsync->id, fsync->interval.count(), fsync->enabled, to_string(fsync->conflict_policy)};
            txn.exec(pqxx::prepped{"update_sync_and_fsync"}, p);
        } else if (type == vh::vault::model::VaultType::S3) {
            const auto rsync = std::static_pointer_cast<RemotePolicy>(sync);
            pqxx::params p{rsync->id, rsync->interval.count(), rsync->enabled, to_string(rsync->strategy),
                           to_string(rsync->conflict_policy)};
            append_s3_budget(p, rsync->s3_request_budget);
            append_remote_index_age(p, rsync);
            append_list_every(p, rsync);
            txn.exec(pqxx::prepped{"update_sync_and_rsync"}, p);
        } else throw std::runtime_error("Unsupported VaultType in updateVaultSync(): " + to_string(type));
        if (also) also(txn);
    });
}

std::string Vault::getVaultMountPoint(unsigned int vaultId) {
    return Transactions::exec("Vault::getVaultMountPoint", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"get_vault_mount_point"}, pqxx::params{vaultId});
        if (res.empty()) throw std::runtime_error("Vault not found for ID: " + std::to_string(vaultId));
        return res.one_field_ref().as<std::string>();
    });
}

unsigned int Vault::getVaultOwnerId(unsigned int vaultId) {
    return Transactions::exec("Vault::getVaultOwnerId", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"get_vault_owner_id"}, pqxx::params{vaultId});
        if (res.empty()) throw std::runtime_error("Vault not found for ID: " + std::to_string(vaultId));
        return res.one_field_ref().as<unsigned int>();
    });
}

}
