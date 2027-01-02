#include "protocols/ws/Handler.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/handler/CloudRelay.hpp"
#include "protocols/ws/handler/Connector.hpp"
#include "protocols/ws/handler/Auth.hpp"
#include "protocols/ws/handler/Mfa.hpp"
#include "protocols/ws/handler/StepUp.hpp"
#include "protocols/ws/handler/Approvals.hpp"
#include "protocols/ws/handler/Devices.hpp"
#include "protocols/ws/handler/MirrorFollow.hpp"
#include "protocols/ws/handler/MirrorLeave.hpp"
#include "protocols/ws/handler/Mirrors.hpp"
#include "protocols/ws/handler/PeerProxy.hpp"
#include "protocols/ws/handler/PeerPolicy.hpp"
#include "protocols/ws/handler/Peers.hpp"
#include "protocols/ws/handler/fs/Changes.hpp"
#include "protocols/ws/handler/fs/Local.hpp"
#include "protocols/ws/handler/fs/Storage.hpp"
#include "protocols/ws/handler/rbac/Permissions.hpp"
#include "protocols/ws/handler/Settings.hpp"
#include "protocols/ws/handler/SettingsChange.hpp"
#include "protocols/ws/handler/SetupGuide.hpp"
#include "protocols/ws/handler/Audit.hpp"
#include "protocols/ws/handler/Fixes.hpp"
#include "protocols/ws/handler/Health.hpp"
#include "protocols/ws/handler/Email.hpp"
#include "protocols/ws/handler/Pricing.hpp"
#include "protocols/ws/handler/S3Gateway.hpp"
#include "protocols/ws/handler/Groups.hpp"
#include "protocols/ws/handler/Meta.hpp"
#include "protocols/ws/handler/Stats.hpp"
#include "protocols/ws/handler/SyncConflicts.hpp"
#include "protocols/ws/handler/OutsideChanges.hpp"
#include "protocols/ws/handler/SyncProgress.hpp"
#include "protocols/ws/handler/dashboard/Preferences.hpp"
#include "protocols/ws/handler/rbac/roles/Admin.hpp"
#include "protocols/ws/handler/rbac/roles/Vault.hpp"
#include "protocols/ws/handler/vault/Vaults.hpp"
#include "protocols/ws/handler/vault/APIKeys.hpp"
#include "protocols/ws/handler/Aws.hpp"
#include "protocols/ws/handler/vault/Keys.hpp"
#include "protocols/ws/handler/vault/Opaque.hpp"
#include "protocols/ws/handler/OpaqueMirrors.hpp"
#include "protocols/ws/handler/Upstream.hpp"
#include "protocols/ws/handler/Recovery.hpp"
#include "protocols/ws/handler/Trash.hpp"
#include "protocols/ws/handler/share/Download.hpp"
#include "protocols/ws/handler/share/Filesystem.hpp"
#include "protocols/ws/handler/share/Links.hpp"
#include "protocols/ws/handler/share/Packages.hpp"
#include "protocols/ws/handler/share/Preview.hpp"
#include "protocols/ws/handler/share/Sessions.hpp"
#include "protocols/ws/handler/share/Transfers.hpp"
#include "protocols/ws/handler/share/Upload.hpp"
#include "protocols/ws/handler/lockbox/Lockboxes.hpp"
#include "protocols/ws/handler/lockbox/Public.hpp"
#include "log/Registry.hpp"

using namespace vh::protocols::ws;

void Handler::registerAllHandlers(const std::shared_ptr<Router>& r) {
    registerAuthHandlers(r);
    registerMetaHandlers(r);
    registerFileSystemHandlers(r);
    registerStorageHandlers(r);
    registerAPIKeyHandlers(r);
    registerUpstreamHandlers(r);
    registerRecoveryHandlers(r);
    registerRoleHandlers(r);
    registerPermissionsHandlers(r);
    registerSettingsHandlers(r);
    registerEmailHandlers(r);
    registerPricingHandlers(r);
    registerS3GatewayHandlers(r);
    registerGroupHandlers(r);
    registerStatHandlers(r);
    registerSyncConflictHandlers(r);
    registerDashboardPreferenceHandlers(r);
    registerShareManagementHandlers(r);
    registerShareSessionHandlers(r);
    registerShareFilesystemHandlers(r);
    registerShareDownloadHandlers(r);
    registerSharePreviewHandlers(r);
    registerShareUploadHandlers(r);
    registerLockboxHandlers(r);
    registerPackageHandlers(r);
    registerDeviceHandlers(r);
    registerPeerHandlers(r);
    registerVaultKeyHandlers(r);

    log::Registry::ws()->debug("[WebSocketHandler] All handlers registered successfully.");
}

void Handler::registerAuthHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("auth.login", &handler::Auth::login);
    r->registerPayload("auth.register", &handler::Auth::registerUser);
    r->registerPayload("auth.user.delete", &handler::Auth::deleteUser);
    r->registerSessionOnlyHandler("auth.logout", &handler::Auth::logout);
    r->registerPayload("auth.user.update", &handler::Auth::updateUser);
    r->registerPayload("auth.user.change_password", &handler::Auth::changePassword);
    r->registerHandlerWithToken("auth.isAuthenticated", &handler::Auth::isUserAuthenticated);
    r->registerPayload("auth.user.get", &handler::Auth::getUser);
    r->registerPayload("auth.user.get.byName", &handler::Auth::getUserByName);
    r->registerSessionOnlyHandler("auth.users.list", &handler::Auth::listUsers);
    r->registerSessionOnlyHandler("auth.security.status", &handler::Auth::securityStatus);
    r->registerHandlerWithToken("auth.refresh", &handler::Auth::refreshToken);
    r->registerSessionOnlyHandler("auth.activity", &handler::Auth::activity);
    r->registerSessionOnlyHandler("auth.sessions.list", &handler::Auth::listSessions);
    r->registerPayload("auth.sessions.revoke", &handler::Auth::revokeSessions);
    // #357: the second sign-in step, guided enrollment and the account's factors (handler/Mfa.hpp).
    r->registerPayload("auth.mfa.verify", &handler::Mfa::verify);
    r->registerSessionOnlyHandler("auth.mfa.cancel", &handler::Mfa::cancel);
    r->registerSessionOnlyHandler("auth.mfa.status", &handler::Mfa::status);
    r->registerPayload("auth.mfa.webauthn.register.options", &handler::Mfa::registerOptions);
    r->registerPayload("auth.mfa.webauthn.register.finish", &handler::Mfa::registerFinish);
    r->registerPayload("auth.mfa.totp.enroll.start", &handler::Mfa::totpStart);
    r->registerPayload("auth.mfa.totp.enroll.confirm", &handler::Mfa::totpConfirm);
    r->registerPayload("auth.mfa.factor.rename", &handler::Mfa::renameFactor);
    r->registerPayload("auth.mfa.factor.remove", &handler::Mfa::removeFactor);
    r->registerSessionOnlyHandler("auth.mfa.recovery.generate", &handler::Mfa::generateRecovery);
    r->registerPayload("auth.mfa.recovery.acknowledge", &handler::Mfa::acknowledgeRecovery);
    // #360: another account's MFA (ops/Mfa.hpp).
    r->registerPayload("auth.mfa.admin.status", &handler::Mfa::adminStatus);
    r->registerPayload("auth.mfa.admin.require", &handler::Mfa::adminRequire);
    r->registerPayload("auth.mfa.admin.reset", &handler::Mfa::adminReset);
    // #358: discoverable sign-in with a passkey alone.
    r->registerSessionOnlyHandler("auth.passkey.options", &handler::Mfa::passkeyOptions);
    r->registerPayload("auth.passkey.login", &handler::Mfa::passkeyLogin);
    // #359: step-up
    r->registerPayload("auth.stepup.begin", &handler::StepUp::begin);
    r->registerPayload("auth.stepup.finish", &handler::StepUp::finish);
    r->registerPayload("auth.stepup.cancel", &handler::StepUp::cancel);
    // design/core/identity-gates.md: identity checks (handler/StepUp.hpp).
    r->registerSessionOnlyHandler("auth.identity.status", &handler::Identity::status);
    r->registerSessionOnlyHandler("auth.identity.lock", &handler::Identity::lock);
    // #361: a person approving a paired device's request in the console (web sessions only).
    r->registerSessionOnlyHandler("auth.approval.list", &handler::Approvals::list);
    r->registerPayload("auth.approval.approve", &handler::Approvals::approve);
    r->registerPayload("auth.approval.deny", &handler::Approvals::deny);
}

// Paired devices (ops::devices). Which sessions reach which is the router's decision (classifyCommand).
// design/peers/link.md: linked servers (handler/Peers.hpp).
void Handler::registerPeerHandlers(const std::shared_ptr<Router>& r) {
    r->registerSessionOnlyHandler("peer.pairing.open", &handler::Peers::pairingOpen);
    r->registerSessionOnlyHandler("peer.pairing.close", &handler::Peers::pairingClose);
    r->registerSessionOnlyHandler("peer.pairing.pending", &handler::Peers::pairingPending);
    r->registerPayload("peer.pairing.approve", &handler::Peers::pairingApprove);
    r->registerPayload("peer.pairing.deny", &handler::Peers::pairingDeny);
    r->registerPayload("peer.link.start", &handler::Peers::linkStart);
    r->registerPayload("peer.link.status", &handler::Peers::linkStatus);
    r->registerPayload("peer.link.cancel", &handler::Peers::linkCancel);
    r->registerPayload("peer.list", &handler::Peers::list);
    r->registerPayload("peer.get", &handler::Peers::get);
    r->registerPayload("peer.proxy.set", &handler::PeerProxy::set);
    r->registerHandler("peer.proxy.list", &handler::PeerProxy::list);
    r->registerPayload("peer.proxy.stop", &handler::PeerProxy::stop);
    r->registerPayload("peer.proxy.offer", &handler::PeerProxy::offer);
    r->registerPayload("peer.proxy.links", &handler::PeerProxy::links);
    r->registerPayload("peer.proxy.refused", &handler::PeerProxy::refused);
    r->registerPayload("peer.proxy.room", &handler::PeerProxy::roomHere);
    r->registerHandler("peer.proxy.visit", &handler::PeerProxy::visit);
    r->registerHandler("peer.proxy.fetch", &handler::PeerProxy::fetch);
    r->registerPayload("peer.introduction.set", &handler::Peers::introduce);
    r->registerPayload("peer.rename", &handler::Peers::rename);
    r->registerPayload("peer.unlink", &handler::Peers::unlink);
    r->registerPayload("peer.policy.get", &handler::PeerPolicy::get);
    r->registerPayload("peer.policy.set", &handler::PeerPolicy::set);
    r->registerPayload("peer.policy.account.set", &handler::PeerPolicy::setAccount);
    r->registerPayload("peer.pair.request", &handler::Peers::pairRequest);
    r->registerPayload("peer.pair.confirm", &handler::Peers::pairConfirm);
    r->registerPayload("peer.pair.status", &handler::Peers::pairStatus);
    r->registerPayload("peer.hello", &handler::Peers::hello);
    r->registerSessionOnlyHandler("peer.ping", &handler::Peers::ping);
    r->registerHandler("peer.prices.artifact", &handler::Peers::priceArtifact);
    r->registerPayload("peer.endpoints", &handler::Peers::endpoints);
    r->registerPayload("peer.identity.rotate", &handler::Peers::identityRotate);
    r->registerSessionOnlyHandler("peer.unlinked", &handler::Peers::unlinked);
    // Mirror phase 2 wave 3, piece A: starting a mirror (handler/Mirrors.hpp; design/peers/mirror.md).
    r->registerPayload("mirror.add", &handler::Mirrors::add);
    r->registerSessionOnlyHandler("mirror.pending", &handler::Mirrors::pending);
    r->registerPayload("mirror.accept", &handler::Mirrors::accept);
    r->registerPayload("mirror.decline", &handler::Mirrors::decline);
    r->registerPayload("mirror.cancel", &handler::Mirrors::cancel);
    r->registerSessionOnlyHandler("mirror.list", &handler::Mirrors::list);
    r->registerPayload("mirror.get", &handler::Mirrors::get);
    r->registerPayload("mirror.accept_all.set", &handler::Mirrors::acceptAllSet);
    r->registerPayload("mirror.keep_removed.set", &handler::Mirrors::keepRemovedSet);
    // How long an orphaned mirror is kept (#554; mirror/retention/Retention.hpp).
    r->registerPayload("mirror.retain", &handler::Mirrors::retain);
    r->registerPayload("mirror.retain_default", &handler::Mirrors::retainDefault);
    r->registerPayload("mirror.retain_default.set", &handler::Mirrors::retainDefaultSet);
    r->registerPayload("mirror.mirror_all.set", &handler::Mirrors::mirrorAllSet);
    r->registerPayload("mirror.held.list", &handler::Mirrors::heldList);
    r->registerPayload("mirror.held.discard", &handler::Mirrors::heldDiscard);
    r->registerPayload("mirror.held.retry", &handler::Mirrors::heldRetry);
    r->registerPayload("mirror.resync", &handler::Mirrors::resync);
    r->registerPayload("mirror.switch", &handler::Mirrors::switchRole);
    r->registerPayload("mirror.takeover", &handler::Mirrors::takeover);
    r->registerPayload("mirror.relink.compare", &handler::Mirrors::relinkCompare);
    r->registerPayload("mirror.relink.get", &handler::Mirrors::relinkGet);
    r->registerPayload("mirror.relink.entries", &handler::Mirrors::relinkEntries);
    r->registerPayload("mirror.relink.plan", &handler::Mirrors::relinkPlan);
    r->registerPayload("mirror.relink.apply", &handler::Mirrors::relinkApply);
    r->registerPayload("mirror.relink.pending", &handler::Mirrors::relinkPending);
    r->registerPayload("mirror.relink.accept", &handler::Mirrors::relinkAccept);
    r->registerPayload("mirror.relink.decline", &handler::Mirrors::relinkDecline);
    r->registerPayload("mirror.relink.approve", &handler::Mirrors::relinkApprove);
    r->registerPayload("peer.mirror.offer", &handler::Mirrors::offer);
    r->registerPayload("peer.mirror.answer", &handler::Mirrors::answer);
    r->registerPayload("peer.mirror.keys", &handler::Mirrors::keys);
    r->registerPayload("peer.mirror.begin", &handler::Mirrors::begin);
    r->registerPayload("peer.mirror.grant", &handler::Mirrors::grant);
    r->registerPayload("peer.mirror.cancel", &handler::Mirrors::cancelWire);
    // Key rotation on a mirrored vault (mirror/rotate/Rotate.hpp).
    r->registerPayload("peer.mirror.key", &handler::Mirrors::key);
    // Opaque copies (#554 slice B+C; handler/OpaqueMirrors.hpp): the offer handshake, no data yet.
    r->registerPayload("mirror.opaque.offer", &handler::OpaqueMirrors::offer);
    r->registerPayload("mirror.opaque.cancel", &handler::OpaqueMirrors::cancel);
    r->registerPayload("mirror.opaque.get", &handler::OpaqueMirrors::get);
    r->registerSessionOnlyHandler("mirror.opaque.list", &handler::OpaqueMirrors::list);
    r->registerSessionOnlyHandler("mirror.opaque.pending", &handler::OpaqueMirrors::pending);
    r->registerPayload("mirror.opaque.accept", &handler::OpaqueMirrors::accept);
    r->registerPayload("mirror.opaque.decline", &handler::OpaqueMirrors::decline);
    r->registerPayload("mirror.opaque.sync", &handler::OpaqueMirrors::sync);
    r->registerPayload("mirror.opaque.end", &handler::OpaqueMirrors::end);
    r->registerPayload("mirror.opaque.remove", &handler::OpaqueMirrors::remove);
    // How long a copy whose link has ended is kept (#554; mirror/opaque/Retention.hpp).
    r->registerPayload("mirror.opaque.retain", &handler::OpaqueMirrors::retain);
    r->registerPayload("mirror.opaque.retain_default", &handler::OpaqueMirrors::retainDefault);
    r->registerPayload("mirror.opaque.retain_default.set", &handler::OpaqueMirrors::retainDefaultSet);
    r->registerPayload("peer.opaque.offer", &handler::OpaqueMirrors::offerWire);
    r->registerPayload("peer.opaque.answer", &handler::OpaqueMirrors::answerWire);
    r->registerPayload("peer.opaque.cancel", &handler::OpaqueMirrors::cancelWire);
    r->registerPayload("peer.opaque.objects", &handler::OpaqueMirrors::objectsWire);
    r->registerPayload("peer.opaque.generations", &handler::OpaqueMirrors::generationsWire);
    r->registerPayload("peer.opaque.delete", &handler::OpaqueMirrors::deleteWire);
    r->registerPayload("peer.opaque.retention", &handler::OpaqueMirrors::retentionWire);
    r->registerPayload("peer.opaque.end", &handler::OpaqueMirrors::endWire);
    r->registerPayload("peer.opaque.removed", &handler::OpaqueMirrors::removedWire);
    // Claiming an orphaned copy over the link (#554; mirror/opaque/Orphans.hpp).
    r->registerPayload("mirror.opaque.orphans", &handler::OpaqueMirrors::orphans);
    r->registerPayload("peer.opaque.verifier", &handler::OpaqueMirrors::verifierWire);
    r->registerPayload("peer.opaque.orphans", &handler::OpaqueMirrors::orphansWire);
    r->registerPayload("peer.opaque.claim", &handler::OpaqueMirrors::claimWire);
    r->registerPayload("peer.opaque.claim.end", &handler::OpaqueMirrors::claimEndWire);
    r->registerPayload("peer.opaque.claim.envelopes", &handler::OpaqueMirrors::claimEnvelopesWire);
    r->registerPayload("peer.opaque.rebind", &handler::OpaqueMirrors::rebindWire);
    r->registerPayload("peer.opaque.rebind.state", &handler::OpaqueMirrors::rebindStateWire);

    // The server mirror's data plane (wave 3 piece B; design/peers/mirror.md "As built: following the core").
    r->registerPayload("peer.mirror.tree", &handler::MirrorFollow::tree);
    r->registerPayload("peer.mirror.log", &handler::MirrorFollow::log);
    r->registerPayload("peer.mirror.ack", &handler::MirrorFollow::ack);
    r->registerPayload("peer.mirror.notify", &handler::MirrorFollow::notify);
    // A change made on the mirror (wave 4 piece B; design/peers/mirror.md "As built: a change made on the mirror").
    r->registerPayload("peer.mirror.submit", &handler::MirrorFollow::submit);
    r->registerPayload("peer.mirror.submit-linked", &handler::MirrorFollow::submitLinked);
    r->registerPayload("peer.mirror.account-roles", &handler::MirrorFollow::accountRoles);
    // Leaving a mirror (wave 5 piece A; design/peers/mirror.md "As built: leaving a mirror").
    r->registerPayload("mirror.detach.preview", &handler::MirrorLeave::detachPreview);
    r->registerPayload("mirror.detach", &handler::MirrorLeave::detach);
    r->registerPayload("mirror.detach.copy", &handler::MirrorLeave::detachCopy);
    r->registerPayload("mirror.detach.copy.get", &handler::MirrorLeave::detachCopyGet);
    r->registerPayload("mirror.detach.copy.cancel", &handler::MirrorLeave::detachCopyCancel);
    r->registerPayload("mirror.versions.set", &handler::MirrorLeave::versionsSet);
    r->registerPayload("mirror.held.get", &handler::MirrorLeave::heldGet);
    r->registerPayload("peer.mirror.detached", &handler::MirrorLeave::detached);
    r->registerPayload("peer.mirror.deleting", &handler::MirrorLeave::deleting);
    r->registerPayload("peer.mirror.resync", &handler::MirrorFollow::resync);
    r->registerPayload("peer.mirror.switch.request", &handler::MirrorFollow::switchRequest);
    r->registerPayload("peer.mirror.switch.prepare", &handler::MirrorFollow::switchPrepare);
    r->registerPayload("peer.mirror.switch.commit", &handler::MirrorFollow::switchCommit);
    r->registerPayload("peer.mirror.promoted", &handler::MirrorFollow::promoted);
    // Relink (mirror/relink/Relink.hpp).
    r->registerPayload("peer.mirror.relink.request", &handler::MirrorFollow::relinkRequest);
    r->registerPayload("peer.mirror.relink.answer", &handler::MirrorFollow::relinkAnswer);
    r->registerPayload("peer.mirror.relink.propose", &handler::MirrorFollow::relinkPropose);
    r->registerPayload("peer.mirror.relink.cancel", &handler::MirrorFollow::relinkCancel);
    r->registerPayload("peer.mirror.relink.state", &handler::MirrorFollow::relinkState);
    r->registerPayload("peer.mirror.relink.tree", &handler::MirrorFollow::relinkTree);
    r->registerPayload("peer.mirror.relink.prepare", &handler::MirrorFollow::relinkPrepare);
    r->registerPayload("peer.mirror.relink.go", &handler::MirrorFollow::relinkGo);
    r->registerPayload("peer.mirror.relink.abort", &handler::MirrorFollow::relinkAbort);
}

void Handler::registerDeviceHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("device.pair.request", &handler::Devices::pairRequest);
    r->registerPayload("device.pair.confirm", &handler::Devices::pairConfirm);
    r->registerPayload("device.pair.status", &handler::Devices::pairStatus);
    r->registerPayload("device.identity.rotate", &handler::Devices::identityRotate);
    r->registerSessionOnlyHandler("device.server.identity", &handler::Devices::serverIdentity);
    r->registerSessionOnlyHandler("device.endpoints", &handler::Devices::endpoints);
    r->registerPayload("device.pairing.open",
                       Router::RawPayloadHandler([](const json& payload, const std::shared_ptr<Session>& session) {
                           return handler::Devices::pairingOpen(payload, session);
                       }));
    r->registerPayload("device.pairing.close", &handler::Devices::pairingClose);
    r->registerSessionOnlyHandler("device.pairing.pending", &handler::Devices::pairingPending);
    r->registerPayload("device.pairing.approve", &handler::Devices::pairingApprove);
    r->registerPayload("device.pairing.deny", &handler::Devices::pairingDeny);
    r->registerPayload("device.list", &handler::Devices::list);
    r->registerPayload("device.rename", &handler::Devices::rename);
    r->registerPayload("device.revoke", &handler::Devices::revoke);
    r->registerPayload("device.scope.set", &handler::Devices::scopeSet);
    r->registerSessionOnlyHandler("device.remote.status", &handler::Devices::remoteStatus);
    r->registerSessionOnlyHandler("device.remote.enable", &handler::Devices::remoteEnable);
    r->registerSessionOnlyHandler("device.remote.disable", &handler::Devices::remoteDisable);
    // #361: device approvals (a paired device's own session).
    r->registerPayload("device.approval.challenge", &handler::Approvals::challenge);
    r->registerPayload("device.approval.submit", &handler::Approvals::submit);
    r->registerPayload("device.approval.request", &handler::Approvals::request);
    r->registerPayload("device.approval.status", &handler::Approvals::status);
    r->registerPayload("device.approval.key.register", &handler::Approvals::keyRegister);
    r->registerPayload("device.approval.key.replace", &handler::Approvals::keyReplace);
    // #362: key-backup grants (a console session for its own devices, a device for itself).
    r->registerSessionOnlyHandler("device.backup.grant.list", &handler::Devices::backupGrantList);
    r->registerPayload("device.backup.grant.create", &handler::Devices::backupGrantCreate);
    r->registerPayload("device.backup.grant.extend", &handler::Devices::backupGrantExtend);
    r->registerPayload("device.backup.grant.confirm", &handler::Devices::backupGrantConfirm);
    r->registerPayload("device.backup.grant.revoke", &handler::Devices::backupGrantRevoke);
}

// Vault key backup (ops::vault_keys). Export, confirm and import answer only a paired device's session; the ops
// refuse any other with data.code export_requires_device / import_requires_device (D4).
void Handler::registerVaultKeyHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("vault.keys.status", &handler::VaultKeys::status);
    r->registerPayload("vault.keys.export", &handler::VaultKeys::exportKeys);
    r->registerPayload("vault.keys.export.confirm", &handler::VaultKeys::confirmExport);
    r->registerPayload("vault.keys.import", &handler::VaultKeys::importKeys);
    // Recovery recipients (#370): add and revoke refuse any session but a paired device's (recipient_requires_device).
    r->registerPayload("vault.keys.recipients.list", &handler::VaultKeys::listRecipients);
    r->registerPayload("vault.keys.recipients.add", &handler::VaultKeys::addRecipient);
    r->registerPayload("vault.keys.recipients.revoke", &handler::VaultKeys::revokeRecipient);
    // #371: a vault rebuilt from its bucket; a paired device only (recover_requires_device), keys step-up.
    r->registerPayload("vault.recover", &handler::VaultKeys::recover);
    // #373: the bucket layout migration path_v0 -> opaque_v1.
    r->registerPayload("vault.layout.status", &handler::VaultKeys::layoutStatus);
    r->registerPayload("vault.layout.migrate", &handler::VaultKeys::layoutMigrate);
    r->registerPayload("vault.layout.cleanup", &handler::VaultKeys::layoutCleanup);
    // Spec 06 §7: what the vault's bucket supports for writes that must never overwrite (probed now, recorded).
    r->registerPayload("vault.storage.probe", &handler::VaultKeys::storageProbe);
    r->registerPayload("vault.identity.status", &handler::Identity::vaultStatus);
    r->registerPayload("vault.identity.set", &handler::Identity::vaultSet);
    // #553: the read-outs of the opaque vaults hosted here (super admins; the dump is CLI-only).
    r->registerSessionOnlyHandler("vault.opaque.list", &handler::OpaqueVaults::list);
    r->registerPayload("vault.opaque.get", &handler::OpaqueVaults::get);
    // design/storage/attach-remote.md: a local vault becomes an S3/R2 vault in place and back (attach, detach,
    // status, abort).
    r->registerPayload("vault.remote.attach", &handler::VaultKeys::remoteAttach);
    r->registerPayload("vault.remote.detach", &handler::VaultKeys::remoteDetach);
    r->registerPayload("vault.remote.status", &handler::VaultKeys::remoteStatus);
    r->registerPayload("vault.remote.abort", &handler::VaultKeys::remoteAbort);
    r->registerPayload("vault.remote.add", &handler::VaultKeys::remoteAdd);
    r->registerPayload("vault.remote.list", &handler::VaultKeys::remoteList);
    r->registerPayload("vault.remote.set", &handler::VaultKeys::remoteSet);
    r->registerPayload("vault.remote.remove", &handler::VaultKeys::remoteRemove);
    r->registerPayload("vault.remote.catch_up", &handler::VaultKeys::remoteCatchUp);
    r->registerPayload("vault.remote.catch_up_all", &handler::VaultKeys::remoteCatchUpAll);
    // design/cloud/key-manager.md: the linked account's recovery key (confirm: a paired device only).
    r->registerPayload("cloud.key.status", &handler::VaultKeys::cloudKeyStatus);
    r->registerPayload("cloud.key.confirm", &handler::VaultKeys::cloudKeyConfirm);
    r->registerPayload("cloud.key.policy.confirm", &handler::VaultKeys::cloudKeyPolicyConfirm);
    r->registerPayload("cloud.key.refresh", &handler::VaultKeys::cloudKeyRefresh);
    r->registerPayload("cloud.link.status", &handler::VaultKeys::cloudLinkStatus);
    // design/cloud/managed-remotes.md: managed storage (intents only; the background service talks to the cloud).
    r->registerPayload("cloud.storage.status", &handler::VaultKeys::cloudStorageStatus);
    r->registerPayload("cloud.storage.switch", &handler::VaultKeys::cloudStorageSwitch);
    r->registerPayload("cloud.storage.offer.accept", &handler::VaultKeys::cloudStorageOfferAccept);
    r->registerPayload("cloud.storage.offer.decline", &handler::VaultKeys::cloudStorageOfferDecline);
    r->registerPayload("cloud.storage.rotate", &handler::VaultKeys::cloudStorageRotate);
    r->registerPayload("cloud.storage.ended.confirm", &handler::VaultKeys::cloudStorageEndedConfirm);
    r->registerPayload("cloud.storage.new_vaults", &handler::VaultKeys::cloudStorageNewVaults);
    r->registerPayload("cloud.storage.billing.handoff", &handler::VaultKeys::cloudStorageBillingHandoff);
    r->registerPayload("cloud.storage.request.approve", &handler::VaultKeys::cloudStorageRequestApprove);
    r->registerPayload("cloud.storage.request.cancel", &handler::VaultKeys::cloudStorageRequestCancel);
    // design/cloud/relay.md: the relay's local switch (the service talks to the cloud).
    r->registerPayload("cloud.relay.status", &handler::CloudRelay::status);
    r->registerPayload("cloud.relay.enable", &handler::CloudRelay::enable);
    r->registerPayload("cloud.relay.disable", &handler::CloudRelay::disable);
    // design/core/mcp-remote-signin.md: remote connectors (ops::connector).
    r->registerPayload("connector.status", &handler::Connector::status);
    r->registerPayload("connector.enable", &handler::Connector::enable);
    r->registerPayload("connector.disable", &handler::Connector::disable);
    r->registerPayload("connector.policy.update", &handler::Connector::policyUpdate);
    r->registerPayload("connector.grants.list", &handler::Connector::grantsList);
    r->registerPayload("connector.grants.revoke", &handler::Connector::grantsRevoke);
    r->registerPayload("connector.clients.list", &handler::Connector::clientsList);
    r->registerPayload("connector.clients.add", &handler::Connector::clientsAdd);
    r->registerPayload("connector.clients.remove", &handler::Connector::clientsRemove);
}

void Handler::registerMetaHandlers(const std::shared_ptr<Router>& r) {
    r->registerEmptyHandler("meta.contract.get", &handler::Meta::contract);
    // `commands` is what this router registers (read per hello: registration finishes after this line).
    r->registerPayload("meta.hello", [router = std::weak_ptr<Router>(r)](const json& payload,
                                                                         const std::shared_ptr<Session>& session) {
        const auto self = router.lock();
        return handler::Meta::hello(payload, session, self ? self->commands() : std::vector<std::string>{});
    });
}

void Handler::registerFileSystemHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("fs.upload.start", &handler::fs::Storage::startUpload);
    r->registerPayload("fs.upload.finish", &handler::fs::Storage::finishUpload);
    r->registerPayload("fs.upload.cancel", &handler::fs::Storage::cancelUpload);
    r->registerPayload("fs.download.start", &handler::share::Download::nativeStart);
    r->registerPayload("fs.download.chunk", &handler::share::Download::nativeChunk);
    r->registerPayload("fs.download.cancel", &handler::share::Download::nativeCancel);
    r->registerPayload("fs.dir.create", &handler::fs::Storage::mkdir);
    r->registerPayload("fs.dir.list", &handler::fs::Storage::listDir);
    r->registerPayload("fs.search", &handler::fs::Storage::search);
    // Of a share page, too, and that may be a linked server's.
    r->registerHandler("fs.metadata", handler::PeerProxy::listCommand("fs.metadata", &handler::fs::Storage::metadata));
    r->registerHandler("fs.list", handler::PeerProxy::listCommand("fs.list", &handler::fs::Storage::list));
    r->registerPayload("fs.entry.delete", &handler::fs::Storage::remove);
    r->registerPayload("fs.entry.move", &handler::fs::Storage::move);
    r->registerPayload("fs.entry.rename", &handler::fs::Storage::rename);
    r->registerPayload("fs.entry.copy", &handler::fs::Storage::copy);
    r->registerPayload("fs.entry.duplicate.check", &handler::fs::Storage::checkDuplicate);
    r->registerPayload("fs.replace.check", &handler::fs::Storage::checkReplace);
    r->registerPayload("fs.replace.ask.get", &handler::fs::Storage::replaceAsk);
    r->registerPayload("fs.replace.ask.set", &handler::fs::Storage::setReplaceAsk);
    r->registerPayload("fs.keep.set", &handler::fs::Local::keepSet);
    r->registerPayload("fs.store.set", &handler::fs::Local::storeSet);
    r->registerPayload("fs.keep.clear", &handler::fs::Local::keepClear);
    r->registerPayload("fs.keep.show", &handler::fs::Local::keepShow);
    r->registerPayload("fs.free", &handler::fs::Local::free);
    r->registerPayload("fs.local.status", &handler::fs::Local::status);
    r->registerPayload("fs.local.job.get", &handler::fs::Local::job);
    r->registerPayload("fs.local.job.stop", &handler::fs::Local::jobStop);
    r->registerPayload("fs.changes.list", &handler::fs::Changes::list);
    r->registerPayload("fs.changes.subscribe", &handler::fs::Changes::subscribe);
    r->registerPayload("fs.changes.unsubscribe", &handler::fs::Changes::unsubscribe);
}

void Handler::registerStorageHandlers(const std::shared_ptr<Router>& r) {
    r->registerSessionOnlyHandler("storage.vault.list", &handler::Vaults::list);
    r->registerSessionOnlyHandler("storage.vault.accessible.list", &handler::Vaults::listAccessible);
    r->registerPayload("storage.vault.add", &handler::Vaults::add);
    r->registerPayload("storage.vault.update", &handler::Vaults::update);
    r->registerPayload("storage.vault.remove", &handler::Vaults::remove);
    r->registerPayload("storage.vault.remove.plan", &handler::Vaults::removalPlan);
    r->registerSessionOnlyHandler("storage.vault.deleted.list", &handler::Vaults::listDeleted);
    r->registerPayload("storage.vault.restore", &handler::Vaults::restore);
    r->registerPayload("storage.vault.get", &handler::Vaults::get);
    r->registerPayload("storage.vault.sync", &handler::Vaults::sync);
}

void Handler::registerAPIKeyHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("storage.apiKey.add", &handler::APIKeys::add);
    r->registerPayload("storage.apiKey.update", &handler::APIKeys::update);
    r->registerPayload("storage.apiKey.remove", &handler::APIKeys::remove);
    r->registerSessionOnlyHandler("storage.apiKey.list", &handler::APIKeys::list);
    r->registerPayload("storage.apiKey.get", &handler::APIKeys::get);
    r->registerPayload("aws.setup", &handler::Aws::setup);
}

// File recovery (ops::recovery): recovery points, restore plans, snapshots, costs and the vault policy.
void Handler::registerRecoveryHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("recovery.list", &handler::Recovery::list);
    r->registerPayload("recovery.inspect", &handler::Recovery::inspect);
    r->registerPayload("recovery.plan", &handler::Recovery::plan);
    r->registerPayload("recovery.plan.get", &handler::Recovery::planGet);
    r->registerPayload("recovery.restore", &handler::Recovery::restore);
    r->registerPayload("recovery.snapshot.create", &handler::Recovery::snapshotCreate);
    r->registerPayload("recovery.point.delete", &handler::Recovery::pointDelete);
    r->registerPayload("recovery.costs", &handler::Recovery::costs);
    r->registerPayload("vault.recovery.status", &handler::Recovery::vaultStatus);
    r->registerPayload("vault.recovery.update", &handler::Recovery::vaultUpdate);
    r->registerPayload("vault.recovery.disclosure", &handler::Recovery::vaultDisclosure);
    r->registerPayload("vault.recovery.suspend", &handler::Recovery::vaultSuspend);
}

void Handler::registerUpstreamHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("upstream.admin.enable", &handler::Upstream::adminEnable);
    r->registerPayload("upstream.admin.disable", &handler::Upstream::adminDisable);
    r->registerPayload("upstream.admin.status", &handler::Upstream::adminStatus);
    r->registerPayload("upstream.bucket.list", &handler::Upstream::bucketList);
    r->registerPayload("upstream.bucket.protect", &handler::Upstream::bucketProtect);
    r->registerPayload("upstream.bucket.unprotect", &handler::Upstream::bucketUnprotect);
    r->registerPayload("upstream.bucket.inspect", &handler::Upstream::bucketInspect);
    r->registerPayload("upstream.bucket.lifecycle.set", &handler::Upstream::bucketLifecycleSet);
    r->registerPayload("upstream.bucket.adopt.preflight", &handler::Upstream::bucketAdoptPreflight);
    r->registerPayload("upstream.bucket.detach", &handler::Upstream::bucketDetach);
    r->registerPayload("upstream.bucket.cleanup.preflight", &handler::Upstream::bucketCleanupPreflight);
    r->registerPayload("upstream.bucket.cleanup", &handler::Upstream::bucketCleanup);
    r->registerPayload("upstream.events.enable", &handler::Upstream::eventsEnable);
    r->registerPayload("upstream.events.disable", &handler::Upstream::eventsDisable);
    r->registerPayload("upstream.events.repair", &handler::Upstream::eventsRepair);
    r->registerPayload("upstream.events.status", &handler::Upstream::eventsStatus);
    r->registerPayload("upstream.audit.list", &handler::Upstream::auditList);
}

void Handler::registerRoleHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("role.admin.add", &handler::rbac::roles::Admin::add);
    r->registerPayload("role.admin.update", &handler::rbac::roles::Admin::update);
    r->registerPayload("role.admin.delete", &handler::rbac::roles::Admin::remove);
    r->registerPayload("role.admin.get", &handler::rbac::roles::Admin::get);
    r->registerPayload("role.admin.get.byName", &handler::rbac::roles::Admin::getByName);
    r->registerSessionOnlyHandler("roles.admin.list", &handler::rbac::roles::Admin::list);

    r->registerPayload("role.vault.add", &handler::rbac::roles::Vault::add);
    r->registerPayload("role.vault.update", &handler::rbac::roles::Vault::update);
    r->registerPayload("role.vault.delete", &handler::rbac::roles::Vault::remove);
    r->registerPayload("role.vault.get", &handler::rbac::roles::Vault::get);
    r->registerPayload("role.vault.get.byName", &handler::rbac::roles::Vault::getByName);
    r->registerSessionOnlyHandler("roles.vault.list", &handler::rbac::roles::Vault::list);
    r->registerPayload("roles.vault.list.assigned", &handler::rbac::roles::Vault::listAssigned);

    r->registerPayload("role.vault.assign", &handler::rbac::roles::Vault::assign);
    r->registerPayload("role.vault.unassign", &handler::rbac::roles::Vault::unassign);
    r->registerPayload("role.vault.overrides.list", &handler::rbac::roles::Vault::listOverrides);
    r->registerPayload("role.vault.overrides.add", &handler::rbac::roles::Vault::addOverrides);
    r->registerPayload("role.vault.overrides.update", &handler::rbac::roles::Vault::updateOverride);
    r->registerPayload("role.vault.overrides.remove", &handler::rbac::roles::Vault::removeOverride);
}

void Handler::registerPermissionsHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayloadOnly("permission.get", &handler::rbac::Permissions::get);
    r->registerPayloadOnly("permission.get.byName", &handler::rbac::Permissions::getByName);
    r->registerEmptyHandler("permissions.list", &handler::rbac::Permissions::list);
}

void Handler::registerSettingsHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("trash.list", &handler::Trash::list);
    r->registerPayload("trash.restore", &handler::Trash::restore);
    r->registerPayload("trash.empty", &handler::Trash::empty);
    r->registerPayload("trash.keep.get", &handler::Trash::keepGet);
    r->registerPayload("trash.keep.set", &handler::Trash::keepSet);
    r->registerPayload("trash.check", &handler::Trash::check);
    r->registerSessionOnlyHandler("trash.server.get", &handler::Trash::serverGet);
    r->registerPayload("trash.server.set", &handler::Trash::serverSet);
    r->registerPayload("diag.rules.list", &handler::Fixes::rulesList);
    r->registerPayload("diag.fix.apply", &handler::Fixes::apply);
    r->registerPayload("health.findings.list", &handler::Health::findingsList);
    r->registerPayload("health.events.list", &handler::Health::eventsList);
    r->registerPayload("health.finding.acknowledge", &handler::Health::findingAcknowledge);
    r->registerPayload("health.finding.silence", &handler::Health::findingSilence);
    r->registerPayload("health.finding.unsilence", &handler::Health::findingUnsilence);
    r->registerSessionOnlyHandler("health.subscribe", &handler::Health::subscribe);
    r->registerSessionOnlyHandler("health.unsubscribe", &handler::Health::unsubscribe);
    r->registerPayload("audit.list", &handler::Audit::list);
    r->registerSessionOnlyHandler("audit.verify", &handler::Audit::verify);
    r->registerPayload("audit.export", &handler::Audit::exportEvents);
    r->registerSessionOnlyHandler("settings.get", &handler::Settings::get);
    r->registerSessionOnlyHandler("settings.policy.get", &handler::Settings::policy);
    r->registerPayload("settings.update", &handler::Settings::update);
    r->registerPayload("settings.change.get", &handler::SettingsChange::get);
    r->registerPayload("settings.change.question", &handler::SettingsChange::question);
    r->registerPayload("settings.change.review", &handler::SettingsChange::review);
    r->registerPayload("settings.change.save", &handler::SettingsChange::save);
    r->registerPayload("settings.change.undo", &handler::SettingsChange::undo);
    r->registerPayload("setup.guide.get", &handler::SetupGuide::get);
    r->registerSessionOnlyHandler("setup.guide.state", &handler::SetupGuide::state);
    r->registerPayload("setup.guide.answer", &handler::SetupGuide::answer);
    r->registerPayload("setup.guide.recommended", &handler::SetupGuide::recommended);
    r->registerPayload("setup.guide.update", &handler::SetupGuide::update);
}

void Handler::registerEmailHandlers(const std::shared_ptr<Router>& r) {
    r->registerSessionOnlyHandler("email.config.get", &handler::Email::config);
    r->registerPayload("email.config.update", &handler::Email::updateConfig);
    r->registerPayload("email.provider.secret.set", &handler::Email::setProviderSecret);
    r->registerPayload("email.test.send", &handler::Email::testSend);
    r->registerPayload("email.history", &handler::Email::history);
}

void Handler::registerPricingHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("pricing.budget.policy.list", &handler::Pricing::policyList);
    r->registerPayload("pricing.budget.policy.upsert", &handler::Pricing::policyUpsert);
    r->registerPayload("pricing.budget.policy.disable", &handler::Pricing::policyDisable);
    r->registerPayload("pricing.budget.ledger.list", &handler::Pricing::ledgerList);
    r->registerPayload("pricing.budget.status", &handler::Pricing::status);
    r->registerPayload("pricing.budget.preflight", &handler::Pricing::preflight);
    r->registerPayload("pricing.budget.override.request", &handler::Pricing::overrideRequest);
    r->registerPayload("pricing.budget.override.approve", &handler::Pricing::overrideApprove);
    r->registerPayload("pricing.budget.override.deny", &handler::Pricing::overrideDeny);
    r->registerPayload("pricing.budget.override.list", &handler::Pricing::overrideList);
    r->registerPayload("pricing.notifications.list", &handler::Pricing::notificationsList);
    r->registerPayload("pricing.notifications.ack", &handler::Pricing::notificationsAck);
    r->registerSessionOnlyHandler("pricing.source.get", &handler::Pricing::sourceGet);
    r->registerPayload("pricing.source.set", &handler::Pricing::sourceSet);
    r->registerSessionOnlyHandler("pricing.status", &handler::Pricing::sourceStatus);
}

void Handler::registerS3GatewayHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("s3.gateway.status", &handler::S3Gateway::status);
    r->registerPayload("s3.gateway.credentials.create", &handler::S3Gateway::credentialsCreate);
    r->registerPayload("s3.gateway.credentials.list", &handler::S3Gateway::credentialsList);
    r->registerPayload("s3.gateway.credentials.revoke", &handler::S3Gateway::credentialsRevoke);
    r->registerPayload("s3.gateway.credentials.scope.update", &handler::S3Gateway::credentialsScopeUpdate);
    r->registerPayload("s3.gateway.credentials.defaultRole.get", &handler::S3Gateway::credentialsDefaultRoleGet);
    r->registerPayload("s3.gateway.credentials.defaultRole.set", &handler::S3Gateway::credentialsDefaultRoleSet);
    r->registerPayload("s3.gateway.credentials.defaultRole.clear", &handler::S3Gateway::credentialsDefaultRoleClear);
    r->registerPayload("s3.gateway.credentials.selectedVaults.list", &handler::S3Gateway::credentialsSelectedVaultsList);
    r->registerPayload("s3.gateway.credentials.selectedVaults.replace", &handler::S3Gateway::credentialsSelectedVaultsReplace);
    r->registerPayload("s3.gateway.credentials.selectedVaults.add", &handler::S3Gateway::credentialsSelectedVaultsAdd);
    r->registerPayload("s3.gateway.credentials.selectedVaults.remove", &handler::S3Gateway::credentialsSelectedVaultsRemove);
    r->registerPayload("s3.gateway.credentials.defaultRole.overrides.list", &handler::S3Gateway::credentialsDefaultRoleOverridesList);
    r->registerPayload("s3.gateway.credentials.defaultRole.overrides.add", &handler::S3Gateway::credentialsDefaultRoleOverridesAdd);
    r->registerPayload("s3.gateway.credentials.defaultRole.overrides.remove", &handler::S3Gateway::credentialsDefaultRoleOverridesRemove);
    r->registerPayload("s3.gateway.credentials.roles.list", &handler::S3Gateway::credentialsRolesList);
    r->registerPayload("s3.gateway.credentials.roles.assign", &handler::S3Gateway::credentialsRolesAssign);
    r->registerPayload("s3.gateway.credentials.roles.revoke", &handler::S3Gateway::credentialsRolesRevoke);
    r->registerPayload("s3.gateway.credentials.roles.overrides.list", &handler::S3Gateway::credentialsRoleOverridesList);
    r->registerPayload("s3.gateway.credentials.roles.overrides.add", &handler::S3Gateway::credentialsRoleOverridesAdd);
    r->registerPayload("s3.gateway.credentials.roles.overrides.remove", &handler::S3Gateway::credentialsRoleOverridesRemove);
    r->registerPayload("s3.gateway.credentials.upstream.set", &handler::S3Gateway::credentialsUpstreamSet);
    r->registerPayload("s3.gateway.upstreamProfiles.list", &handler::S3Gateway::upstreamProfilesList);
    r->registerPayload("s3.gateway.upstreamProfiles.create", &handler::S3Gateway::upstreamProfilesCreate);
    r->registerPayload("s3.gateway.upstreamProfiles.update", &handler::S3Gateway::upstreamProfilesUpdate);
    r->registerPayload("s3.gateway.upstreamProfiles.delete", &handler::S3Gateway::upstreamProfilesDelete);
    r->registerPayload("s3.gateway.buckets.list", &handler::S3Gateway::bucketsList);
    r->registerPayload("s3.gateway.buckets.bind", &handler::S3Gateway::bucketsBind);
    r->registerPayload("s3.gateway.buckets.unbind", &handler::S3Gateway::bucketsUnbind);
    r->registerPayload("s3.gateway.buckets.createLocal", &handler::S3Gateway::bucketsCreateLocal);
    r->registerPayload("s3.gateway.buckets.createRemoteCache", &handler::S3Gateway::bucketsCreateRemoteCache);
    r->registerPayload("s3.gateway.budget.policy.list", &handler::S3Gateway::budgetPolicyList);
    r->registerPayload("s3.gateway.budget.policy.upsert", &handler::S3Gateway::budgetPolicyUpsert);
    r->registerPayload("s3.gateway.budget.policy.disable", &handler::S3Gateway::budgetPolicyDisable);
    r->registerPayload("s3.gateway.budget.ledger.list", &handler::S3Gateway::budgetLedgerList);
    r->registerPayload("s3.gateway.budget.status", &handler::S3Gateway::budgetStatus);
}

void Handler::registerGroupHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("group.add", &handler::Groups::add);
    r->registerPayload("group.update", &handler::Groups::update);
    r->registerPayload("group.remove", &handler::Groups::remove);
    r->registerPayload("group.member.add", &handler::Groups::addMember);
    r->registerPayload("group.member.remove", &handler::Groups::removeMember);
    r->registerPayload("group.get", &handler::Groups::get);
    r->registerPayload("group.get.byName", &handler::Groups::getByName);
    r->registerPayload("groups.list.byUser", &handler::Groups::listByUser);
    r->registerSessionOnlyHandler("groups.list", &handler::Groups::list);
}

void Handler::registerSyncConflictHandlers(const std::shared_ptr<Router>& r) {
    r->registerSessionOnlyHandler("sync.conflicts.summary", &handler::SyncConflicts::summary);
    r->registerPayload("sync.conflicts.list", &handler::SyncConflicts::list);
    r->registerPayload("sync.conflicts.resolve", &handler::SyncConflicts::resolve);
    r->registerPayload("sync.progress.get", &handler::SyncProgress::get);
    r->registerPayload("sync.progress.subscribe", &handler::SyncProgress::subscribe);
    r->registerPayload("sync.progress.unsubscribe", &handler::SyncProgress::unsubscribe);
    r->registerPayload("sync.hybrid.review", &handler::SyncProgress::hybridReview);
    r->registerPayload("sync.hybrid.convert", &handler::SyncProgress::hybridConvert);
    r->registerPayload("sync.bucket.get", &handler::SyncProgress::bucketGet);
    r->registerPayload("sync.bucket.resend", &handler::SyncProgress::bucketResend);
    r->registerPayload("sync.outside.list", &handler::OutsideChanges::list);
    r->registerPayload("sync.outside.files", &handler::OutsideChanges::files);
    r->registerPayload("sync.outside.decide", &handler::OutsideChanges::decide);
    r->registerPayload("sync.outside.hold", &handler::OutsideChanges::hold);
    r->registerPayload("sync.parity.get", &handler::SyncProgress::parity);
    r->registerPayload("sync.parity.missing", &handler::SyncProgress::missing);
}

void Handler::registerStatHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("stats.vault", &handler::Stats::vault);
    r->registerPayload("stats.vault.sync", &handler::Stats::vaultSync);
    r->registerPayload("stats.vault.sync.runs", &handler::Stats::vaultSyncRuns);
    r->registerPayload("stats.vault.activity", &handler::Stats::vaultActivity);
    r->registerPayload("stats.vault.shares", &handler::Stats::vaultShares);
    r->registerPayload("stats.vault.recovery", &handler::Stats::vaultRecovery);
    r->registerPayload("stats.vault.operations", &handler::Stats::vaultOperations);
    r->registerPayload("stats.vault.storage", &handler::Stats::vaultStorage);
    r->registerPayload("stats.vault.retention", &handler::Stats::vaultRetention);
    r->registerPayload("stats.vault.trends", &handler::Stats::vaultTrends);
    r->registerPayload("stats.vault.security", &handler::Stats::vaultSecurity);
    r->registerPayload("stats.dashboard.overview", &handler::Stats::dashboardOverview);
    r->registerSessionOnlyHandler("stats.dashboard.severity", &handler::Stats::dashboardSeverity);
    r->registerSessionOnlyHandler("stats.system.health", &handler::Stats::systemHealth);
    r->registerSessionOnlyHandler("stats.system.threadpools", &handler::Stats::systemThreadPools);
    r->registerSessionOnlyHandler("stats.system.fuse", &handler::Stats::systemFuse);
    r->registerSessionOnlyHandler("stats.system.db", &handler::Stats::systemDb);
    r->registerSessionOnlyHandler("stats.system.operations", &handler::Stats::systemOperations);
    r->registerSessionOnlyHandler("stats.system.connections", &handler::Stats::systemConnections);
    r->registerSessionOnlyHandler("stats.system.storage", &handler::Stats::systemStorage);
    r->registerSessionOnlyHandler("stats.system.retention", &handler::Stats::systemRetention);
    r->registerPayload("stats.system.trends", &handler::Stats::systemTrends);
    r->registerPayload("stats.pricing.budget", &handler::Stats::pricingBudget);
    r->registerPayload("stats.vault.pricing", &handler::Stats::vaultPricing);
    r->registerSessionOnlyHandler("stats.system.pricing", &handler::Stats::systemPricing);
    r->registerSessionOnlyHandler("stats.fs.cache", &handler::Stats::fsCache);
    r->registerSessionOnlyHandler("stats.http.cache", &handler::Stats::httpCache);
}

void Handler::registerDashboardPreferenceHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("dashboard.preferences.get", &handler::dashboard::Preferences::get);
    r->registerPayload("dashboard.preferences.update", &handler::dashboard::Preferences::update);
    r->registerPayload("dashboard.preferences.reset", &handler::dashboard::Preferences::reset);
}

void Handler::registerShareManagementHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("share.link.create", &handler::share::Links::create);
    r->registerPayload("share.link.get", &handler::share::Links::get);
    r->registerPayload("share.link.list", &handler::share::Links::list);
    r->registerPayload("share.link.update", &handler::share::Links::update);
    r->registerPayload("share.link.revoke", &handler::share::Links::revoke);
    r->registerPayload("share.link.rotate_token", &handler::share::Links::rotateToken);
    r->registerPayload("share.through.options", &handler::share::Links::throughOptions);
    r->registerHandler("share.address.check", &handler::PeerProxy::checkAddress);
    r->registerHandler("share.through.room", &handler::PeerProxy::room);
    r->registerSessionOnlyHandler("share.address.suggestions", &handler::PeerProxy::suggestAddresses);
    r->registerPayload("share.transfer.list", &handler::share::Transfers::list);
    r->registerPayload("share.transfer.notices", &handler::share::Transfers::notices);
}

void Handler::registerPackageHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("package.options", &handler::share::Packages::options);
    r->registerPayload("package.list", &handler::share::Packages::list);
    r->registerPayload("package.get", &handler::share::Packages::get);
    r->registerPayload("package.create", &handler::share::Packages::create);
    r->registerPayload("package.update", &handler::share::Packages::update);
    r->registerPayload("package.pause", &handler::share::Packages::pause);
    r->registerPayload("package.resume", &handler::share::Packages::resume);
    r->registerPayload("package.end", &handler::share::Packages::end);
    r->registerPayload("package.delete", &handler::share::Packages::remove);
    r->registerPayload("package.link", &handler::share::Packages::link);
    r->registerPayload("package.link.replace", &handler::share::Packages::replaceLink);
    // The page of whoever gets one: a socket nobody is signed in on.
    r->registerHandler("package.public.open", handler::PeerProxy::visitorCommand("package.public.open", &handler::share::PackageVisitor::open));
    r->registerHandler("package.public.code", handler::PeerProxy::visitorCommand("package.public.code", &handler::share::PackageVisitor::sendCode));
    r->registerHandler("package.public.confirm", handler::PeerProxy::visitorCommand("package.public.confirm", &handler::share::PackageVisitor::confirmCode));
}

void Handler::registerShareSessionHandlers(const std::shared_ptr<Router>& r) {
    r->registerHandler("share.session.open", handler::PeerProxy::enterCommand("share.session.open", &handler::share::Sessions::open));
    r->registerHandler("share.email.challenge.start",
                       handler::PeerProxy::enterCommand("share.email.challenge.start", &handler::share::Sessions::startEmailChallenge));
    r->registerHandler("share.email.challenge.confirm",
                       handler::PeerProxy::enterCommand("share.email.challenge.confirm", &handler::share::Sessions::confirmEmailChallenge));
}

void Handler::registerShareFilesystemHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("share.fs.metadata", &handler::share::Filesystem::metadata);
    r->registerPayload("share.fs.list", &handler::share::Filesystem::list);
}

void Handler::registerShareDownloadHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("share.download.start", &handler::share::Download::start);
    r->registerPayload("share.download.chunk", &handler::share::Download::chunk);
    r->registerPayload("share.download.cancel", &handler::share::Download::cancel);
}

void Handler::registerSharePreviewHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("share.preview.get", &handler::share::Preview::get);
}

void Handler::registerShareUploadHandlers(const std::shared_ptr<Router>& r) {
    r->registerPayload("share.upload.start", &handler::share::Upload::start);
    r->registerPayload("share.upload.finish", &handler::share::Upload::finish);
    r->registerPayload("share.upload.cancel", &handler::share::Upload::cancel);
}

void Handler::registerLockboxHandlers(const std::shared_ptr<Router>& r) {
    // Management: signed-in console and device sessions (Router::classifyCommand; never share, never MCP).
    r->registerPayload("lockbox.create", &handler::lockbox::Lockboxes::create);
    r->registerPayload("lockbox.list", &handler::lockbox::Lockboxes::list);
    r->registerPayload("lockbox.get", &handler::lockbox::Lockboxes::get);
    r->registerPayload("lockbox.collect", &handler::lockbox::Lockboxes::collect);
    r->registerPayload("lockbox.purge", &handler::lockbox::Lockboxes::purge);
    r->registerPayload("lockbox.revoke", &handler::lockbox::Lockboxes::revoke);
    r->registerPayload("lockbox.delete", &handler::lockbox::Lockboxes::remove);
    // The lockbox page: a /ws/lockbox session only.
    r->registerPayload("lockbox.public.open", &handler::lockbox::Public::open);
    r->registerPayload("lockbox.public.submit", &handler::lockbox::Public::submit);
}
