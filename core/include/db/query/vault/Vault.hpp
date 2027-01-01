#pragma once

#include "db/model/ListQueryParams.hpp"
#include "sync/Fwd.hpp"
#include "vault/Fwd.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <vector>
#include <functional>
#include <pqxx/transaction>
#include <string>
#include <optional>

namespace vh::db::query::vault {

class Vault {
    using V = vh::vault::model::Vault;
    using P = vh::sync::model::Policy;
    using VaultPtr = std::shared_ptr<V>;
    using PolicyPtr = std::shared_ptr<P>;
    using VaultT = vh::vault::model::VaultType;

public:
    Vault() = default;

    static unsigned int upsertVault(const VaultPtr& vault,
                                 const PolicyPtr& sync = nullptr);
    static void removeVault(unsigned int vaultId);
    // Identity checks (migration 178): the vault's three flags, as given.
    static void setIdentityCheck(unsigned int vaultId, bool required, bool allowS3, bool allowShares);
    static VaultPtr getVault(unsigned int vaultID);
    static VaultPtr getVault(const std::string& name, unsigned int ownerId);
    // One page (100 rows unless params.limit says otherwise): list surfaces only.
    static std::vector<VaultPtr> listVaults(const std::optional<VaultT>& type = std::nullopt, model::ListQueryParams&& params = {});
    // Every vault not deleted, by id, unpaginated: what needs all of them (the storage engines, accessible vaults).
    static std::vector<VaultPtr> listLiveVaults();
    // The name of every vault by id, those deleted and not yet purged too: for findings, which know vaults by id.
    [[nodiscard]] static std::map<std::uint32_t, std::string> names();
    static std::vector<VaultPtr> listUserVaults(unsigned int userId, const std::optional<VaultT>& type = std::nullopt, model::ListQueryParams&& params = {});

    // `also` runs in the same transaction.
    static void updateVaultSync(const PolicyPtr& sync, const VaultT& type, const std::function<void(pqxx::work&)>& also = {});

    // Counts deleted vaults pending purge too: their names stay reserved (#162).
    [[nodiscard]] static bool vaultExists(const std::string& name, unsigned int ownerId);

    // The vault (live or deleted) bound to this API key and bucket, if any.
    struct BucketOwner {
        unsigned int vault_id{};
        std::string vault_name;
        bool deleted{};
    };
    [[nodiscard]] static std::optional<BucketOwner> bucketOwner(unsigned int apiKeyId, const std::string& bucket);

    [[nodiscard]] static bool vaultRootExists(unsigned int vaultId);

    [[nodiscard]] static unsigned int maxVaultId();

    static bool localDiskVaultExists();

    [[nodiscard]] static std::string getVaultMountPoint(unsigned int vaultId);

    static std::string getVaultOwnersName(unsigned int vaultId);
    [[nodiscard]] static unsigned int getVaultOwnerId(unsigned int vaultId);
};

}
