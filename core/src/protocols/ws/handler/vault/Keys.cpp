#include "protocols/ws/handler/vault/Keys.hpp"
#include "protocols/ws/handler/vault/RemoteId.hpp"
#include "ops/Pricing.hpp"

#include "ops/Cloud.hpp"
#include "ops/CloudKeys.hpp"
#include "ops/CloudStorage.hpp"
#include "ops/Error.hpp"
#include "ops/RecoveryRecipients.hpp"
#include "ops/VaultKeys.hpp"
#include "ops/VaultLayout.hpp"
#include "ops/VaultRecover.hpp"
#include "ops/VaultRemote.hpp"
#include "ops/VaultStorage.hpp"
#include "rbac/identities/User.hpp"
#include "protocols/ws/Session.hpp"

#include <nlohmann/json.hpp>

namespace vh::protocols::ws::handler {

namespace {

namespace keys = ::vh::ops::vault_keys;

const ops::Actor& actorOf(const std::shared_ptr<Session>& session) {
    if (!session || !session->user) throw ops::Denied("not authenticated");
    return session->user;
}

// Which transport this is, for D4: a paired device's session, or anything else (a browser session).
keys::Channel channelOf(const std::shared_ptr<Session>& session) {
    return session && session->isDeviceSession() && session->devicePeer() ? keys::Channel::Device
                                                                          : keys::Channel::Console;
}

unsigned int requiredVaultId(const json& payload) {
    if (!payload.is_object() || !payload.contains("vault_id") || !payload.at("vault_id").is_number_unsigned() ||
        payload.at("vault_id").get<uint64_t>() == 0 || payload.at("vault_id").get<uint64_t>() > UINT32_MAX)
        throw ops::Invalid("vault_id is required (a positive integer)");
    return payload.at("vault_id").get<unsigned int>();
}

// The API key and bucket of vault.remote.attach and .add, and the optional members they share.
struct BucketPayload {
    unsigned int api_key_id{};
    std::string bucket;
    std::optional<std::string> storage_tier;
};

std::optional<std::string> optionalText(const json& payload, const char* key) {
    if (!payload.contains(key) || payload.at(key).is_null()) return std::nullopt;
    if (!payload.at(key).is_string()) throw ops::Invalid(std::string(key) + " must be a string");
    return payload.at(key).get<std::string>();
}

bool optionalFlag(const json& payload, const char* key) {
    if (!payload.contains(key) || payload.at(key).is_null()) return false;
    if (!payload.at(key).is_boolean()) throw ops::Invalid(std::string(key) + " must be a boolean");
    return payload.at(key).get<bool>();
}

BucketPayload bucketFromPayload(const json& payload) {
    if (!payload.contains("api_key_id") || !payload.at("api_key_id").is_number_unsigned() ||
        payload.at("api_key_id").get<uint64_t>() == 0 || payload.at("api_key_id").get<uint64_t>() > UINT32_MAX)
        throw ops::Invalid("api_key_id is required (a positive integer)");
    if (!payload.contains("bucket") || !payload.at("bucket").is_string())
        throw ops::Invalid("bucket is required (a bucket name)");
    return {.api_key_id = payload.at("api_key_id").get<unsigned int>(), .bucket = payload.at("bucket").get<std::string>(),
            .storage_tier = optionalText(payload, "storage_tier")};
}

}

json VaultKeys::status(const json& payload, const std::shared_ptr<Session>& session) {
    std::optional<unsigned int> vaultId;
    if (payload.is_object() && payload.contains("vault_id") && !payload.at("vault_id").is_null())
        vaultId = requiredVaultId(payload);
    json vaults = json::array();
    for (const auto& s : keys::status(actorOf(session), vaultId)) vaults.push_back(keys::toJson(s));
    return {{"vaults", std::move(vaults)}};
}

json VaultKeys::exportKeys(const json& payload, const std::shared_ptr<Session>& session) {
    const auto channel = channelOf(session);
    const auto vaultId = requiredVaultId(payload);
    const auto exported = keys::exportVault(actorOf(session), vaultId, channel);
    // Not marked exported here: the device confirms once it has stored the key (vault.keys.export.confirm).
    return keys::toJson(exported, session->user->name());
}

json VaultKeys::importKeys(const json& payload, const std::shared_ptr<Session>& session) {
    const auto channel = channelOf(session);
    const auto vaultId = requiredVaultId(payload);
    if (!payload.contains("keys") || !(payload.at("keys").is_object() || payload.at("keys").is_array()))
        throw ops::Invalid("keys is required: the key export (one vault object, or the array of an `all` export)");
    std::optional<std::string> confirmName;
    if (payload.contains("confirm_name") && payload.at("confirm_name").is_string())
        confirmName = payload.at("confirm_name").get<std::string>();
    auto mode = keys::ImportMode::Recover;
    if (payload.contains("mode") && !payload.at("mode").is_null()) {
        const auto& m = payload.at("mode");
        if (!m.is_string() || (m.get<std::string>() != "recover" && m.get<std::string>() != "salvage"))
            throw ops::Invalid("mode must be \"recover\" or \"salvage\"");
        if (m.get<std::string>() == "salvage") mode = keys::ImportMode::Salvage;
    }
    return keys::toJson(keys::importKeys(actorOf(session),
                                         {.vault_id = vaultId, .keys = &payload.at("keys"), .confirm_name = confirmName,
                                          .mode = mode},
                                         channel));
}

json VaultKeys::confirmExport(const json& payload, const std::shared_ptr<Session>& session) {
    const auto channel = channelOf(session);
    const auto vaultId = requiredVaultId(payload);
    if (!payload.contains("version") || !payload.at("version").is_number_unsigned())
        throw ops::Invalid("version is required (a positive integer)");
    if (!payload.contains("key_check") || !payload.at("key_check").is_string())
        throw ops::Invalid("key_check is required (32 lowercase hex digits)");
    const auto confirmed = keys::confirmExport(actorOf(session), vaultId, payload.at("version").get<unsigned int>(),
                                               payload.at("key_check").get<std::string>(), channel);
    return {{"vault_id", confirmed.vault_id},
            {"version", confirmed.version},
            {"exported_at", static_cast<int64_t>(confirmed.exported_at)}};
}

json VaultKeys::listRecipients(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::recovery_recipients::toJson(ops::recovery_recipients::list(actorOf(session), requiredVaultId(payload)));
}

json VaultKeys::addRecipient(const json& payload, const std::shared_ptr<Session>& session) {
    const auto channel = channelOf(session);
    const auto vaultId = requiredVaultId(payload);
    bool accountKey = false;
    if (payload.contains("account_key") && !payload.at("account_key").is_null()) {
        if (!payload.at("account_key").is_boolean()) throw ops::Invalid("account_key must be true or false");
        accountKey = payload.at("account_key").get<bool>();
    }
    const bool hasKey = payload.contains("public_key") && !payload.at("public_key").is_null();
    if (hasKey && !payload.at("public_key").is_string()) throw ops::Invalid("public_key must be a string");
    if (!accountKey && !hasKey)
        throw ops::Invalid("public_key is required (an X25519 public key: base64 or hex), or account_key: true");
    std::optional<std::string> label;
    if (payload.contains("label") && !payload.at("label").is_null()) {
        if (!payload.at("label").is_string()) throw ops::Invalid("label must be a string");
        label = payload.at("label").get<std::string>();
    }
    return ops::recovery_recipients::toJson(ops::recovery_recipients::add(
        actorOf(session),
        {.vault_id = vaultId, .public_key = hasKey ? payload.at("public_key").get<std::string>() : std::string{},
         .label = label, .account_key = accountKey},
        channel));
}

json VaultKeys::revokeRecipient(const json& payload, const std::shared_ptr<Session>& session) {
    const auto channel = channelOf(session);
    const auto vaultId = requiredVaultId(payload);
    if (!payload.contains("grant_id") || !payload.at("grant_id").is_string())
        throw ops::Invalid("grant_id is required");
    return ops::recovery_recipients::toJson(ops::recovery_recipients::revoke(
        actorOf(session), vaultId, payload.at("grant_id").get<std::string>(), channel));
}

json VaultKeys::recover(const json& payload, const std::shared_ptr<Session>& session) {
    const auto channel = channelOf(session);
    if (!payload.is_object()) throw ops::Invalid("vault.recover takes an object");
    ops::vault_recover::Request req;
    const auto str = [&](const char* name) -> std::optional<std::string> {
        if (!payload.contains(name) || payload.at(name).is_null()) return std::nullopt;
        if (!payload.at(name).is_string()) throw ops::Invalid(std::string(name) + " must be a string");
        return payload.at(name).get<std::string>();
    };
    const auto flag = [&](const char* name) {
        if (!payload.contains(name) || payload.at(name).is_null()) return false;
        if (!payload.at(name).is_boolean()) throw ops::Invalid(std::string(name) + " must be a boolean");
        return payload.at(name).get<bool>();
    };
    // #554: an opaque copy instead of a bucket: read over the link (opaque_link), or a kept copy held here, claimed in
    // place (opaque_vault, the opaque vault's number here).
    const auto link = str("opaque_link");
    std::optional<uint32_t> held;
    if (payload.contains("opaque_vault") && !payload.at("opaque_vault").is_null()) {
        if (!payload.at("opaque_vault").is_number_unsigned() || payload.at("opaque_vault").get<uint64_t>() == 0 ||
            payload.at("opaque_vault").get<uint64_t>() > UINT32_MAX)
            throw ops::Invalid("opaque_vault must be a positive integer (the opaque vault's number here)");
        held = payload.at("opaque_vault").get<uint32_t>();
    }
    // An orphaned copy a linked server holds, claimed over the link: "<server>:<copy>" (split at the last colon).
    std::optional<ops::vault_recover::Request::Opaque::Orphan> orphan;
    if (const auto o = str("opaque_orphan")) {
        const auto colon = o->rfind(':');
        uint64_t n = 0;
        bool okNumber = colon != std::string::npos && colon > 0 && colon + 1 < o->size();
        if (okNumber) {
            const auto digits = o->substr(colon + 1);
            okNumber = digits.size() <= 10 && std::ranges::all_of(digits, [](const unsigned char c) {
                           return c >= '0' && c <= '9';
                       });
            if (okNumber) n = std::stoull(digits);
            okNumber = okNumber && n > 0 && n <= UINT32_MAX;
        }
        if (!okNumber) throw ops::Invalid("opaque_orphan is <server>:<copy>, the copy's number as mirror.opaque.orphans lists it");
        orphan = ops::vault_recover::Request::Opaque::Orphan{.peer = o->substr(0, colon), .copy = static_cast<uint32_t>(n)};
    }
    if ((link ? 1 : 0) + (held ? 1 : 0) + (orphan ? 1 : 0) > 1)
        throw ops::Invalid("opaque_link, opaque_vault and opaque_orphan name different copies: give one");
    if (link || held || orphan) {
        if ((payload.contains("api_key_id") && !payload.at("api_key_id").is_null()) || str("bucket"))
            throw ops::Invalid(std::string(link ? "opaque_link" : held ? "opaque_vault" : "opaque_orphan") +
                               " replaces api_key_id and bucket");
        req.opaque.emplace();
        req.opaque->link = link;
        req.opaque->held = held;
        req.opaque->orphan = orphan;
        if (payload.contains("opaque_keep_copy") && !payload.at("opaque_keep_copy").is_null()) {
            if (!payload.at("opaque_keep_copy").is_boolean()) throw ops::Invalid("opaque_keep_copy must be a boolean");
            req.opaque->keep_copy = payload.at("opaque_keep_copy").get<bool>();
        }
        if (payload.contains("generation") && !payload.at("generation").is_null()) {
            if (!payload.at("generation").is_number_unsigned() || payload.at("generation").get<uint64_t>() == 0)
                throw ops::Invalid("generation must be a positive integer");
            req.opaque->generation = payload.at("generation").get<uint64_t>();
        }
    } else {
        if (payload.contains("opaque_keep_copy") && payload.at("opaque_keep_copy") == true)
            throw ops::Invalid("opaque_keep_copy keeps an orphaned copy claimed over the link (opaque_orphan)");
        if (payload.contains("generation") && !payload.at("generation").is_null())
            throw ops::Invalid("generation chooses a generation of an opaque copy (opaque_link, opaque_vault, "
                               "opaque_orphan)");
        if (!payload.contains("api_key_id") || !payload.at("api_key_id").is_number_unsigned() ||
            payload.at("api_key_id").get<uint64_t>() == 0 || payload.at("api_key_id").get<uint64_t>() > UINT32_MAX)
            throw ops::Invalid("api_key_id is required (a positive integer)");
        req.api_key_id = payload.at("api_key_id").get<unsigned int>();
        req.bucket = str("bucket").value_or("");
    }
    if (payload.contains("kit") && !payload.at("kit").is_null()) {
        if (!payload.at("kit").is_object()) throw ops::Invalid("kit must be a recovery kit object");
        req.kit = &payload.at("kit");
    }
    if (payload.contains("export") && !payload.at("export").is_null()) {
        if (!(payload.at("export").is_object() || payload.at("export").is_array()))
            throw ops::Invalid("export must be a key export (one vault object, or the array of an `all` export)");
        req.exported = &payload.at("export");
    }
    req.into = str("into");
    req.vault_uid = str("vault_uid");
    if (payload.contains("owner_id") && !payload.at("owner_id").is_null()) {
        if (!payload.at("owner_id").is_number_unsigned() || payload.at("owner_id").get<uint64_t>() > UINT32_MAX)
            throw ops::Invalid("owner_id must be a positive integer");
        req.owner_id = payload.at("owner_id").get<unsigned int>();
    }
    req.accept_rollback = flag("accept_rollback");
    req.dry_run = flag("dry_run");
    req.salvage = flag("salvage");
    req.confirm_name = str("confirm_name");
    return ops::vault_recover::toJson(ops::vault_recover::recover(actorOf(session), req, channel));
}

json VaultKeys::storageProbe(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::vault_storage::toJson(ops::vault_storage::probe(actorOf(session), requiredVaultId(payload),
                                                                remoteFromPayload(payload)));
}

json VaultKeys::remoteAttach(const json& payload, const std::shared_ptr<Session>& session) {
    const auto vaultId = requiredVaultId(payload);
    const auto to = bucketFromPayload(payload);
    const bool acceptUnpriced = optionalFlag(payload, "accept_unpriced");
    std::optional<vh::config::PricingSourcePolicy> pricingSource;
    if (const auto answer = optionalText(payload, "pricing_source")) pricingSource = ops::pricing::policyChoice(*answer);
    return ops::vault_remote::toJson(ops::vault_remote::attach(
        actorOf(session), {.vault_id = vaultId, .api_key_id = to.api_key_id, .bucket = to.bucket,
                           .storage_tier = to.storage_tier, .accept_unpriced = acceptUnpriced,
                           .pricing_source = pricingSource}));
}

json VaultKeys::remoteAdd(const json& payload, const std::shared_ptr<Session>& session) {
    const auto vaultId = requiredVaultId(payload);
    const auto to = bucketFromPayload(payload);
    return ops::vault_remote::toJson(ops::vault_remote::add(
        actorOf(session), {.vault_id = vaultId, .api_key_id = to.api_key_id, .bucket = to.bucket,
                           .name = optionalText(payload, "name"), .storage_tier = to.storage_tier,
                           .start = optionalFlag(payload, "start")}));
}

json VaultKeys::remoteList(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::vault_remote::toJson(ops::vault_remote::list(actorOf(session), requiredVaultId(payload)));
}

json VaultKeys::remoteSet(const json& payload, const std::shared_ptr<Session>& session) {
    ops::vault_remote::SetRequest request{.vault_id = requiredVaultId(payload), .remote = remoteFromPayload(payload),
                                          .read_rank = {}, .paused = {}, .storage_tier = optionalText(payload, "storage_tier")};
    if (payload.contains("read_rank")) {
        const auto& rank = payload.at("read_rank");
        if (!rank.is_null() && (!rank.is_number_integer() || rank.get<int64_t>() < 0 || rank.get<int64_t>() > 1000))
            throw ops::Invalid("read_rank must be 0 to 1000, or null for the price order");
        request.read_rank = rank.is_null() ? std::optional<int>{} : std::make_optional(rank.get<int>());
    }
    if (payload.contains("paused") && !payload.at("paused").is_null()) request.paused = optionalFlag(payload, "paused");
    return {{"remote", ops::vault_remote::toJson(ops::vault_remote::set(actorOf(session), request))}};
}

json VaultKeys::remoteDetach(const json& payload, const std::shared_ptr<Session>& session) {
    const auto vaultId = requiredVaultId(payload);
    if (!payload.contains("confirm") || !payload.at("confirm").is_string())
        throw ops::Invalid("confirm must be the vault's name");
    return ops::vault_remote::toJson(ops::vault_remote::detach(
        actorOf(session), {.vault_id = vaultId, .confirm = payload.at("confirm").get<std::string>()}));
}

json VaultKeys::remoteRemove(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::vault_remote::toJson(ops::vault_remote::remove(
        actorOf(session), {.vault_id = requiredVaultId(payload), .remote = remoteFromPayload(payload),
                           .fetch_first = optionalFlag(payload, "fetch_first"),
                           .archived_ok = optionalFlag(payload, "archived_ok"),
                           .confirm = optionalText(payload, "confirm")}));
}

json VaultKeys::remoteCatchUp(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::vault_remote::toJson(ops::vault_remote::catchUp(
        actorOf(session), {.vault_id = requiredVaultId(payload), .remote = remoteFromPayload(payload),
                           .other_server_off = optionalFlag(payload, "other_server_off"),
                           .confirm = optionalText(payload, "confirm")}));
}

json VaultKeys::remoteCatchUpAll(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::vault_remote::toJson(ops::vault_remote::catchUpAll(
        actorOf(session), {.other_server_off = optionalFlag(payload, "other_server_off"),
                           .confirm = optionalFlag(payload, "confirm")}));
}

json VaultKeys::remoteStatus(const json& payload, const std::shared_ptr<Session>& session) {
    std::optional<unsigned int> vaultId;
    if (payload.is_object() && payload.contains("vault_id") && !payload.at("vault_id").is_null())
        vaultId = requiredVaultId(payload);
    json vaults = json::array();
    for (const auto& s : ops::vault_remote::status(actorOf(session), vaultId, remoteFromPayload(payload))) vaults.push_back(ops::vault_remote::toJson(s));
    return {{"vaults", std::move(vaults)}};
}

json VaultKeys::remoteAbort(const json& payload, const std::shared_ptr<Session>& session) {
    const auto vaultId = requiredVaultId(payload);
    if (!payload.contains("confirm") || !payload.at("confirm").is_string())
        throw ops::Invalid("confirm must be the vault's name");
    return ops::vault_remote::toJson(ops::vault_remote::abort(
        actorOf(session), {.vault_id = vaultId, .confirm = payload.at("confirm").get<std::string>()}));
}

json VaultKeys::layoutStatus(const json& payload, const std::shared_ptr<Session>& session) {
    return ops::vault_layout::toJson(ops::vault_layout::status(actorOf(session), requiredVaultId(payload)).front());
}

json VaultKeys::layoutMigrate(const json& payload, const std::shared_ptr<Session>& session) {
    bool acceptUnpriced = false;
    if (payload.contains("accept_unpriced") && !payload.at("accept_unpriced").is_null()) {
        if (!payload.at("accept_unpriced").is_boolean()) throw ops::Invalid("accept_unpriced must be a boolean");
        acceptUnpriced = payload.at("accept_unpriced").get<bool>();
    }
    return ops::vault_layout::toJson(ops::vault_layout::start(
        actorOf(session), {.vault_id = requiredVaultId(payload), .accept_unpriced = acceptUnpriced}));
}

json VaultKeys::layoutCleanup(const json& payload, const std::shared_ptr<Session>& session) {
    std::optional<std::string> confirm;
    if (payload.contains("confirm") && !payload.at("confirm").is_null()) {
        if (!payload.at("confirm").is_string()) throw ops::Invalid("confirm must be the vault's name");
        confirm = payload.at("confirm").get<std::string>();
    }
    return ops::vault_layout::toJson(
        ops::vault_layout::cleanup(actorOf(session), {.vault_id = requiredVaultId(payload), .confirm = confirm}));
}

json VaultKeys::cloudKeyStatus(const json&, const std::shared_ptr<Session>& session) {
    return ops::cloud_keys::toJson(ops::cloud_keys::status(actorOf(session)));
}

json VaultKeys::cloudKeyConfirm(const json& payload, const std::shared_ptr<Session>& session) {
    const auto channel = channelOf(session);
    if (!payload.contains("fingerprint") || !payload.at("fingerprint").is_string())
        throw ops::Invalid("fingerprint is required (eight groups of four hex digits)");
    return ops::cloud_keys::toJson(
        ops::cloud_keys::confirm(actorOf(session), payload.at("fingerprint").get<std::string>(), channel));
}

json VaultKeys::cloudKeyPolicyConfirm(const json& payload, const std::shared_ptr<Session>& session) {
    const auto channel = channelOf(session);
    if (!payload.contains("sha256") || !payload.at("sha256").is_string() ||
        !payload.contains("deployment_id") || !payload.at("deployment_id").is_string())
        throw ops::Invalid("policy sha256 and deployment_id are required");
    return ops::cloud_keys::toJson(
        ops::cloud_keys::confirmPolicy(actorOf(session), payload.at("sha256").get<std::string>(),
                                       payload.at("deployment_id").get<std::string>(), channel));
}

json VaultKeys::cloudKeyRefresh(const json&, const std::shared_ptr<Session>& session) {
    const auto& actor = actorOf(session);
    if (!actor->isSuperAdmin()) throw ops::Denied("only a super admin can refresh the account recovery key");
    const auto s = ops::cloud_keys::status(actor);
    if (s.state == "unlinked") throw ops::Conflict("this server isn't linked to an account");
    // The network check runs on the background service's thread, never this one.
    ops::cloud_storage::requestKeyCheck();
    return ops::cloud_keys::toJson(s);
}

json VaultKeys::cloudLinkStatus(const json&, const std::shared_ptr<Session>& session) {
    return ops::cloud::toJson(ops::cloud::linkStatus(actorOf(session)));
}

// Named, not anonymous: the unity build joins this file with the other handlers.
namespace cloud_storage_ws {

std::optional<std::vector<unsigned int>> vaultList(const json& payload) {
    if (!payload.is_object() || !payload.contains("vault_ids") || payload.at("vault_ids").is_null()) return std::nullopt;
    if (!payload.at("vault_ids").is_array()) throw ops::Invalid("vault_ids must be an array of vault ids");
    std::vector<unsigned int> out;
    for (const auto& v : payload.at("vault_ids")) {
        if (!v.is_number_unsigned() || v.get<uint64_t>() == 0 || v.get<uint64_t>() > UINT32_MAX)
            throw ops::Invalid("vault_ids must be positive integers");
        out.push_back(v.get<unsigned int>());
    }
    return out;
}

bool requiredBool(const json& payload, const char* key) {
    if (!payload.is_object() || !payload.contains(key) || !payload.at(key).is_boolean())
        throw ops::Invalid(std::string(key) + " is required (true or false)");
    return payload.at(key).get<bool>();
}

uint64_t requiredRequestId(const json& payload) {
    if (!payload.is_object() || !payload.contains("request_id") || !payload.at("request_id").is_number_unsigned() ||
        payload.at("request_id").get<uint64_t>() == 0 || payload.at("request_id").get<uint64_t>() > INT64_MAX)
        throw ops::Invalid("request_id is required (a positive integer)");
    return payload.at("request_id").get<uint64_t>();
}

std::optional<std::string> optionalString(const json& payload, const char* key) {
    if (!payload.is_object() || !payload.contains(key) || payload.at(key).is_null()) return std::nullopt;
    if (!payload.at(key).is_string()) throw ops::Invalid(std::string(key) + " must be a string");
    return payload.at(key).get<std::string>();
}

}

json VaultKeys::cloudStorageStatus(const json&, const std::shared_ptr<Session>& session) {
    return ::vh::ops::cloud_storage::toJson(::vh::ops::cloud_storage::status(actorOf(session)));
}

json VaultKeys::cloudStorageSwitch(const json& payload, const std::shared_ptr<Session>& session) {
    const auto vaultId = requiredVaultId(payload);
    const bool on = cloud_storage_ws::requiredBool(payload, "enabled");
    return ::vh::ops::cloud_storage::toJson(
        ::vh::ops::cloud_storage::setSwitch(actorOf(session), vaultId, on, cloud_storage_ws::optionalString(payload, "confirm"), channelOf(session)));
}

json VaultKeys::cloudStorageOfferAccept(const json& payload, const std::shared_ptr<Session>& session) {
    return ::vh::ops::cloud_storage::toJson(::vh::ops::cloud_storage::acceptOffer(actorOf(session), cloud_storage_ws::vaultList(payload), channelOf(session)));
}

json VaultKeys::cloudStorageOfferDecline(const json& payload, const std::shared_ptr<Session>& session) {
    return ::vh::ops::cloud_storage::toJson(::vh::ops::cloud_storage::declineOffer(actorOf(session), cloud_storage_ws::vaultList(payload), channelOf(session)));
}

json VaultKeys::cloudStorageEndedConfirm(const json&, const std::shared_ptr<Session>& session) {
    return ::vh::ops::cloud_storage::toJson(::vh::ops::cloud_storage::confirmEnded(actorOf(session), channelOf(session)));
}

json VaultKeys::cloudStorageRotate(const json& payload, const std::shared_ptr<Session>& session) {
    return ::vh::ops::cloud_storage::toJson(::vh::ops::cloud_storage::rotate(actorOf(session), requiredVaultId(payload), channelOf(session)));
}

json VaultKeys::cloudStorageNewVaults(const json& payload, const std::shared_ptr<Session>& session) {
    return ::vh::ops::cloud_storage::toJson(::vh::ops::cloud_storage::setNewVaultsDefault(
        actorOf(session), cloud_storage_ws::requiredBool(payload, "enabled"), channelOf(session)));
}

json VaultKeys::cloudStorageRequestApprove(const json& payload, const std::shared_ptr<Session>& session) {
    return ::vh::ops::cloud_storage::toJson(::vh::ops::cloud_storage::approveRequest(
        actorOf(session), cloud_storage_ws::requiredRequestId(payload), channelOf(session)));
}

json VaultKeys::cloudStorageRequestCancel(const json& payload, const std::shared_ptr<Session>& session) {
    return ::vh::ops::cloud_storage::toJson(::vh::ops::cloud_storage::cancelRequest(
        actorOf(session), cloud_storage_ws::requiredRequestId(payload), channelOf(session)));
}

json VaultKeys::cloudStorageBillingHandoff(const json& payload, const std::shared_ptr<Session>& session) {
    const auto kind = cloud_storage_ws::optionalString(payload, "kind");
    if (!kind) throw ops::Invalid("kind is required (checkout or portal)");
    return ::vh::ops::cloud_storage::toJson(
        ::vh::ops::cloud_storage::billingHandoff(actorOf(session), *kind, cloud_storage_ws::optionalString(payload, "plan"), channelOf(session)));
}

}
