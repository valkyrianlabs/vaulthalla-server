#pragma once

#include <memory>
#include <nlohmann/json_fwd.hpp>
#include "protocols/ws/Fwd.hpp"

// vault.keys.* (ops::vault_keys): key backup status for any signed-in session; export, its confirmation and import
// only on a paired device's session (D4: never through the browser; MCP has no ws path at all).
namespace vh::protocols::ws::handler {

using json = nlohmann::json;

struct VaultKeys {
    static json status(const json& payload, const std::shared_ptr<Session>& session);
    static json exportKeys(const json& payload, const std::shared_ptr<Session>& session);
    static json confirmExport(const json& payload, const std::shared_ptr<Session>& session);
    static json importKeys(const json& payload, const std::shared_ptr<Session>& session);
    // Recovery recipients (ops::recovery_recipients, #370): list for any session with the View permission; add and
    // revoke only on a paired device's session (D4; recipient_requires_device otherwise).
    static json listRecipients(const json& payload, const std::shared_ptr<Session>& session);
    static json addRecipient(const json& payload, const std::shared_ptr<Session>& session);
    static json revokeRecipient(const json& payload, const std::shared_ptr<Session>& session);
    // vault.recover (ops::vault_recover, #371): a vault rebuilt from its bucket and the customer's recovery material,
    // only on a paired device's session (recover_requires_device otherwise) with the keys step-up.
    static json recover(const json& payload, const std::shared_ptr<Session>& session);
    // vault.layout.* (ops::vault_layout, #373): the bucket layout migration path_v0 -> opaque_v1 (status, start with
    // a keys step-up, cleanup dry run / confirmation with a data.destroy step-up).
    static json layoutStatus(const json& payload, const std::shared_ptr<Session>& session);
    static json layoutMigrate(const json& payload, const std::shared_ptr<Session>& session);
    static json layoutCleanup(const json& payload, const std::shared_ptr<Session>& session);
    // vault.storage.probe (ops::vault_storage; design/encryption/06-publish-without-preconditions.md §7): what the
    // vault's bucket supports for writes that must never overwrite, probed now and recorded. Any signed-in session
    // with the vault's admin Edit permission.
    static json storageProbe(const json& payload, const std::shared_ptr<Session>& session);
    // vault.remote.* (ops::vault_remote; design/storage/attach-remote.md): a local vault becomes an S3/R2 vault in
    // place. attach and abort with a keys step-up; status for whoever may view the vault.
    static json remoteAttach(const json& payload, const std::shared_ptr<Session>& session);
    // vault.remote.detach: an S3 vault becomes a local vault in place (vault/RemoteDetach.hpp), with a keys step-up.
    static json remoteDetach(const json& payload, const std::shared_ptr<Session>& session);
    // vault.remote.remove: one of several buckets goes, as a detach of that one alone; without confirm only a report.
    static json remoteRemove(const json& payload, const std::shared_ptr<Session>& session);
    // vault.remote.catch_up: a restored server takes in what its buckets hold; without confirm only a report.
    static json remoteCatchUp(const json& payload, const std::shared_ptr<Session>& session);
    // vault.remote.catch_up_all: the same for every encrypted vault of the server, with one answer.
    static json remoteCatchUpAll(const json& payload, const std::shared_ptr<Session>& session);
    static json remoteStatus(const json& payload, const std::shared_ptr<Session>& session);
    // The further buckets of a vault (design/storage/several-buckets.md §3). add only estimates until `start`, which
    // asks a keys step-up.
    static json remoteAdd(const json& payload, const std::shared_ptr<Session>& session);
    static json remoteList(const json& payload, const std::shared_ptr<Session>& session);
    static json remoteSet(const json& payload, const std::shared_ptr<Session>& session);
    // cloud.key.* and cloud.link.status (ops::cloud_keys, ops::cloud; design/cloud/key-manager.md): the linked
    // account's recovery key. status and link status read the database only; refresh asks the background service for
    // a check and answers at once (no cloud call on a ws thread); confirm only on a paired device's session
    // (cloud_key_requires_device otherwise) with the keys step-up.
    static json cloudKeyStatus(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudKeyConfirm(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudKeyPolicyConfirm(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudKeyRefresh(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudLinkStatus(const json& payload, const std::shared_ptr<Session>& session);
    // cloud.storage.* (ops::cloud_storage; design/cloud/managed-remotes.md): managed storage. Status reads the
    // database; the switch, the offer, rotation and the default record intents the background service carries out (no
    // cloud call on a ws thread); billing.handoff asks the cloud for a billing page address on the handler's worker,
    // bounded. No step-up: managed storage adds no decryption path.
    static json cloudStorageStatus(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudStorageSwitch(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudStorageOfferAccept(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudStorageOfferDecline(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudStorageEndedConfirm(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudStorageRotate(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudStorageNewVaults(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudStorageBillingHandoff(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudStorageRequestApprove(const json& payload, const std::shared_ptr<Session>& session);
    static json cloudStorageRequestCancel(const json& payload, const std::shared_ptr<Session>& session);
    static json remoteAbort(const json& payload, const std::shared_ptr<Session>& session);
};

}
