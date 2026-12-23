#include "vault/model/S3Vault.hpp"

#include <paths.h>
#include "db/encoding/has.hpp"
#include "vault/Remotes.hpp"

#include <nlohmann/json.hpp>
#include <pqxx/row>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace vh::vault::model {

std::string_view to_string(const StorageLayout layout) {
    switch (layout) {
    case StorageLayout::Transparent: return "transparent";
    case StorageLayout::PathV0: return "path_v0";
    case StorageLayout::OpaqueV1: return "opaque_v1";
    }
    throw std::invalid_argument("unknown storage layout");
}

StorageLayout storageLayoutFromString(const std::string_view text) {
    if (text == "transparent") return StorageLayout::Transparent;
    if (text == "path_v0") return StorageLayout::PathV0;
    if (text == "opaque_v1") return StorageLayout::OpaqueV1;
    throw std::invalid_argument("unknown storage layout: " + std::string(text));
}

std::string_view describe(const StorageLayout layout) {
    switch (layout) {
    case StorageLayout::Transparent: return "transparent (readable object names, unencrypted objects)";
    case StorageLayout::PathV0: return "path (v0): encrypted objects under their file paths";
    case StorageLayout::OpaqueV1: return "opaque (v1)";
    }
    throw std::invalid_argument("unknown storage layout");
}

StorageLayout layoutFor(const bool encryptUpstream) {
    return encryptUpstream ? StorageLayout::PathV0 : StorageLayout::Transparent;
}

namespace {
std::optional<StorageLayout>& newEncryptingLayoutOverride() {
    static std::optional<StorageLayout> layout;
    return layout;
}
}

StorageLayout layoutForNewVault(const bool encryptUpstream) {
    if (!encryptUpstream) return StorageLayout::Transparent;
    if (paths::isTestMode() && newEncryptingLayoutOverride()) return *newEncryptingLayoutOverride();
    return StorageLayout::OpaqueV1;
}

void setNewEncryptingLayoutForTesting(const std::optional<StorageLayout> layout) {
    if (layout == StorageLayout::Transparent) throw std::invalid_argument("an encrypting vault is never transparent");
    newEncryptingLayoutOverride() = layout;
}

S3Vault::S3Vault(const std::string& name, const unsigned int apiKeyID, std::string bucketName)
    : Vault(), remotes{VaultRemote{.id = 0, .api_key_id = apiKeyID, .bucket = std::move(bucketName),
                                   .storage_tier_id = {}}} {
    this->name = name;
    this->type = VaultType::S3;
    this->is_active = true;
    this->created_at = std::time(nullptr);
}

S3Vault::S3Vault(pqxx::row_ref row)
    : Vault(row),
      encrypt_upstream(row["encrypt_upstream"].as<std::optional<bool>>().value_or(true)),
      storage_layout(db::encoding::try_get<std::string>(row, "storage_layout")
                         .transform([](const std::string& text) { return storageLayoutFromString(text); })
                         .value_or(layoutFor(encrypt_upstream))),
      local_limit_bytes(db::encoding::try_get<uint64_t>(row, "local_limit_bytes")),
      local_bytes(db::encoding::try_get<uint64_t>(row, "local_bytes")) {}

std::string_view to_string(const RemoteState state) {
    switch (state) {
    case RemoteState::Filling: return "filling";
    case RemoteState::Active: return "active";
    case RemoteState::Paused: return "paused";
    case RemoteState::Removing: return "removing";
    }
    return "active";
}

RemoteState remoteStateFromString(const std::string_view text) {
    for (const auto s : {RemoteState::Filling, RemoteState::Active, RemoteState::Paused, RemoteState::Removing})
        if (to_string(s) == text) return s;
    throw std::invalid_argument("unknown remote state: " + std::string(text));
}

const VaultRemote& S3Vault::firstRemote() const noexcept {
    static const VaultRemote none;
    return remotes.empty() ? none : remotes.front();
}

std::string S3Vault::bucketNames() const {
    std::string out;
    for (const auto& remote : remotes) out += (out.empty() ? "" : ", ") + remote.bucket;
    return out;
}

const VaultRemote& S3Vault::onlyRemote() const {
    if (remotes.size() == 1) return remotes.front();
    vault::remotes::requireAtMostOne(id, remotes.size());
    throw std::runtime_error("vault " + std::to_string(id) + " has no remote");
}

VaultRemote& S3Vault::onlyRemote() { return const_cast<VaultRemote&>(std::as_const(*this).onlyRemote()); }

void to_json(nlohmann::json& j, const VaultRemote& r) {
    const auto orNull = [](const auto& v) { return v ? nlohmann::json(*v) : nlohmann::json(nullptr); };
    j = {{"id", r.id},
         {"name", r.name},
         {"api_key_id", r.api_key_id},
         {"bucket", r.bucket},
         {"storage_tier", orNull(r.storage_tier_id)},
         {"state", std::string(to_string(r.state))},
         {"read_rank", orNull(r.read_rank)},
         {"added_at", r.added_at},
         {"active_at", orNull(r.active_at)}};
}

void to_json(nlohmann::json& j, const S3Vault& v) {
    to_json(j, static_cast<const Vault&>(v));
    const auto& remote = v.firstRemote();
    j["api_key_id"] = remote.api_key_id;
    j["bucket"] = remote.bucket;
    j["storage_tier_id"] = remote.storage_tier_id ? nlohmann::json(*remote.storage_tier_id) : nlohmann::json(nullptr);
    j["remotes"] = v.remotes;
    j["encrypt_upstream"] = v.encrypt_upstream;
    j["storage_layout"] = to_string(v.storage_layout);
    j["local_limit_bytes"] = v.local_limit_bytes ? nlohmann::json(*v.local_limit_bytes) : nlohmann::json(nullptr);
    j["local_bytes"] = v.local_bytes ? nlohmann::json(*v.local_bytes) : nlohmann::json(nullptr);
}

void from_json(const nlohmann::json& j, S3Vault& v) {
    from_json(j, static_cast<Vault&>(v));
    if (v.remotes.empty()) v.remotes.emplace_back();
    auto& remote = v.onlyRemote();
    remote.api_key_id = j.at("api_key_id").get<unsigned int>();
    remote.bucket = j.at("bucket").get<std::string>();
    if (j.contains("storage_tier_id") && !j.at("storage_tier_id").is_null())
        remote.storage_tier_id = j.at("storage_tier_id").get<std::string>();
    else
        remote.storage_tier_id = std::nullopt;
    v.encrypt_upstream = j.value("encrypt_upstream", true);
}

}
