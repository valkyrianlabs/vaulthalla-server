#pragma once

#include <nlohmann/json_fwd.hpp>
#include <string>
#include <vector>
#include <ctime>
#include <optional>
#include <memory>
#include "aws/RolesAnywhere.hpp"
#include "vault/Fwd.hpp"
#include "db/Fwd.hpp"

namespace vh::vault::model {

enum class S3Provider {
    AWS, CloudflareR2, Wasabi, BackblazeB2,
    DigitalOcean, MinIO, Ceph, Storj, Other
};

std::string to_string(S3Provider provider);
S3Provider s3_provider_from_string(const std::string& str);

struct APIKey {
    unsigned int id{0};
    unsigned int user_id{0};
    std::string name;
    std::time_t created_at{std::time(nullptr)};

    // S3 standard metadata
    S3Provider provider{S3Provider::AWS};
    std::string access_key;
    std::string region;
    std::string endpoint;

    // How requests are signed (migration 201): with access_key and its secret, or (AWS only) with temporary
    // credentials from IAM Roles Anywhere. A Roles Anywhere key has no access key and no secret. aws::credentialsFor
    // is what signers use for both.
    aws::AuthMode auth{aws::AuthMode::AccessKey};
    std::optional<aws::RolesAnywhere> roles_anywhere;
    [[nodiscard]] bool rolesAnywhere() const { return auth == aws::AuthMode::RolesAnywhere; }

    // Encrypted parts (stored in DB), wrapped under API key master `master_version` (migration 124): the secret and
    // the provider token below always share it.
    std::vector<uint8_t> encrypted_secret_access_key, iv;
    unsigned int master_version{1};

    // Runtime only (never stored in DB)
    std::string secret_access_key;

    // Provider administration (#237, migration 110). An admin-enabled key may also list/create buckets and run the
    // event infrastructure for its account; ops::upstream decides who may use that.
    bool admin_enabled{false};
    std::optional<std::string> provider_account_id;     // resolved account (AWS via STS, R2 from the endpoint)
    std::optional<std::string> admin_capabilities_json; // last capability probe (JSON text)
    std::optional<std::time_t> admin_validated_at;
    // Cloudflare R2 only: the account API token (bearer) for Queues + event notifications. Sealed like the secret.
    std::vector<uint8_t> encrypted_provider_token, provider_token_iv;
    std::string provider_token;                         // runtime only, decrypted on demand; never serialized

    [[nodiscard]] bool hasProviderToken() const { return !encrypted_provider_token.empty() || !provider_token.empty(); }

    // Who issued the key (migration 142): "customer" (every key a person adds) or "cloud" (a managed bucket's key,
    // delivered sealed to this server by the managed-storage service and owned by the vault's owner). A cloud key is
    // read-only to people: ops::api_keys refuses to edit or remove it. cloud_access is what the service lets it do
    // ("full" or "read_delete"), set exactly when origin is "cloud".
    std::string origin{"customer"};
    std::optional<std::string> cloud_access;
    [[nodiscard]] bool cloudIssued() const { return origin == "cloud"; }
    [[nodiscard]] bool editable() const { return !cloudIssued(); }

    APIKey() = default;
    explicit APIKey(pqxx::row_ref row);
    APIKey(unsigned int userId, std::string name,
           S3Provider provider, std::string accessKey,
           std::string secretAccessKey,
           std::string region, std::string endpoint);
};

// JSON
void to_json(nlohmann::json& j, const APIKey& k);
void to_json(nlohmann::json& j, const std::shared_ptr<APIKey>& k);
void to_json(nlohmann::json& j, const std::vector<std::shared_ptr<APIKey>>& k);
void from_json(const nlohmann::json& j, APIKey& key);

// One line for a key that signs with a long-lived AWS access key, naming the command that replaces it with IAM Roles
// Anywhere; empty for every other key.
std::string accessKeyNotice(const APIKey& key);

std::string to_string(const std::shared_ptr<APIKey>& key);
std::string to_string(const std::vector<std::shared_ptr<APIKey>>& keys);

nlohmann::json generate_json_key_object(const std::shared_ptr<Vault>& v,
                                               const std::vector<uint8_t>& key,
                                               const std::shared_ptr<Key>& vk,
                                               const std::string& exportedBy);

// The key's description without the key (vh vault keys inspect). `exportedVersion` and `exportedAt` are the last recorded
// export (db::query::vault::Key::exportRecord): null when there was none, an older version after a rotation.
nlohmann::json generate_json_key_info_object(const std::shared_ptr<Vault>& v,
                                               const std::shared_ptr<Key>& vk,
                                               std::optional<unsigned int> exportedVersion,
                                               std::optional<std::time_t> exportedAt);
}
