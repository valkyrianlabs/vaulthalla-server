// The step-up family table (#359; docs/dev/mfa-design.md section 5.4): which ws command's operation asks for which
// family. The daemon enforces it in the operations (auth::stepup::require); this is what the contract publishes as
// `step_up`, and what core/tests/unit/test_mfa_stepup.cpp holds the daemon to.

#include "Contract.hpp"

#include <algorithm>
#include <stdexcept>

namespace vh::contract {

std::vector<WsStepUp> stepUpTable() {
    constexpr bool kTarget = true;
    std::vector<WsStepUp> out{
        // keys: target-bound (the vault, or all), single use
        {"vault.keys.export", "keys", kTarget,
         "outside the paired device's key-backup grant (device.backup.grant.*: a vault it names, while it is active, "
         "never prompts; the console is refused export_requires_device first)"},
        {"vault.keys.import", "keys", kTarget, "when it writes or salvages"},
        {"vault.keys.recipients.add", "keys", kTarget, "(the console is refused recipient_requires_device first)"},
        {"vault.keys.recipients.revoke", "keys", kTarget, "(the console is refused recipient_requires_device first)"},
        {"cloud.key.confirm", "keys", kTarget, "(the console is refused cloud_key_requires_device first)"},
        {"cloud.key.policy.confirm", "keys", kTarget,
         "bound to the deployment id, policy sequence and full digest; requires the paired device's approval key"},
        {"vault.recover", "keys", kTarget,
         "bound to the bucket, or to the opaque copy (its link, the copy held here, or the linked server and copy number "
         "of an orphan claimed over the link; the console is refused recover_requires_device first)"},
        {"vault.layout.migrate", "keys", kTarget, ""},
        {"vault.remote.attach", "keys", kTarget, ""},
        {"vault.remote.add", "keys", kTarget, "when it starts (start: true), not for the estimate"},
        {"vault.remote.detach", "keys", kTarget, ""},
        {"vault.remote.remove", "keys", kTarget, "when it starts (with confirm), not for the report"},
        {"vault.remote.catch_up", "keys", kTarget, "when it starts (with confirm), not for the report"},
        {"vault.remote.catch_up_all", "keys", kTarget, "when it starts (with confirm), not for the report"},
        {"vault.remote.abort", "keys", kTarget, ""},
        {"mirror.add", "keys", kTarget, "in the web console (bound to the vault): its keys go to another server"},
        {"mirror.opaque.offer", "keys", kTarget,
         "in the web console (bound to the vault): its ciphertext goes to another server, as for vault.remote.attach; "
         "never on a full-access paired device connected directly (its own session confirms it)"},
        {"mirror.relink.apply", "keys", kTarget,
         "in the web console (bound to the vault): the chosen server's data becomes the vault's truth on both"},
        {"mirror.relink.approve", "keys", kTarget,
         "in the web console (bound to the vault): the other server carries out an outcome that changes this vault"},
        {"cloud.storage.switch", "keys", kTarget,
         "on a paired device when it turns a vault on (bound to the vault); the console's on records a request instead"},
        {"cloud.storage.offer.accept", "keys", kTarget,
         "on a paired device (bound to the vaults); the console's accept records requests instead"},
        {"cloud.storage.new_vaults", "keys", kTarget,
         "on a paired device when it turns the policy on (bound to the pinned account key); the console's on records a "
         "request instead"},
        {"cloud.storage.request.approve", "keys", kTarget,
         "bound to the request, its vault or the policy and its account key (the console is refused "
         "storage_request_requires_device first)"},
        {"cloud.storage.request.cancel", "keys", kTarget,
         "paired-device signature bound to the request, its vault or the policy and its account key"},
        {"mirror.mirror_all.set", "keys", kTarget,
         "in the web console when it turns the setting on (bound to the linked server): every vault's keys go there"},
        // device.trust: target-bound (request id + new key + chosen code), single use
        {"device.pairing.approve", "device.trust", kTarget, ""},
        {"device.remote.enable", "device.trust", kTarget, "when remote device connections are off"},
        {"device.scope.set", "device.trust", kTarget, "when it widens the scope"},
        {"cloud.relay.enable", "device.trust", kTarget, "when the relay is off"},
        {"device.approval.key.register", "device.trust", kTarget,
         "never on a full-access device connected directly (it registers its own first key); any other device needs "
         "a console approval (device.approval.request)"},
        {"device.backup.grant.create", "device.trust", kTarget,
         "always (during a recovery cooldown: only the device's approval key, D4)"},
        {"device.backup.grant.extend", "device.trust", kTarget, ""},
        {"device.backup.grant.confirm", "device.trust", kTarget, ""},
        // design/peers/link.md: making a link between two servers (none on a full-access device's session or `vh`)
        {"peer.pairing.approve", "device.trust", kTarget, "in the web console (bound to the request, its key and the code)"},
        {"peer.link.start", "device.trust", kTarget, "in the web console (bound to the key expected and the first endpoint)"},
        // connector.trust: target-bound, single use (design/core/mcp-remote-signin.md)
        {"connector.enable", "connector.trust", kTarget, "when it is off, or on at another origin"},
        {"connector.policy.update", "connector.trust", kTarget, "when the change widens anything"},
        {"connector.clients.add", "connector.trust", kTarget, ""},
        // account.credentials: family-wide, the grant window
        {"auth.user.change_password", "account.credentials", false, ""},
        {"auth.mfa.factor.remove", "account.credentials", false, ""},
        {"auth.mfa.webauthn.register.options", "account.credentials", false,
         "when the account already has a usable factor (not during pending enrollment or a recovery-code session)"},
        {"auth.mfa.webauthn.register.finish", "account.credentials", false,
         "when the account already has a usable factor (not during pending enrollment or a recovery-code session)"},
        {"auth.mfa.totp.enroll.start", "account.credentials", false,
         "when the account already has a usable factor (not during pending enrollment or a recovery-code session)"},
        {"auth.mfa.totp.enroll.confirm", "account.credentials", false,
         "when the account already has a usable factor (not during pending enrollment or a recovery-code session)"},
        {"auth.mfa.recovery.generate", "account.credentials", false,
         "when recovery codes are in force (not on the recovery-code session spending them)"},
        {"auth.mfa.admin.reset", "account.credentials", false, ""},
        {"auth.mfa.admin.require", "identity.admin", false, ""},
        // identity.admin: family-wide
        {"auth.register", "identity.admin", false, ""},
        {"auth.user.update", "identity.admin", false, "a role or activation change, or any change to another account"},
        {"auth.user.delete", "identity.admin", false, ""},
        {"role.admin.add", "identity.admin", false, ""},
        {"role.admin.update", "identity.admin", false, ""},
        {"role.admin.delete", "identity.admin", false, ""},
        {"role.vault.add", "identity.admin", false, ""},
        {"role.vault.update", "identity.admin", false, ""},
        {"role.vault.delete", "identity.admin", false, ""},
        {"role.vault.assign", "identity.admin", false, ""},
        {"role.vault.unassign", "identity.admin", false, ""},
        {"peer.policy.set", "identity.admin", false, ""},
        {"peer.policy.account.set", "identity.admin", false, ""},
        {"role.vault.overrides.add", "identity.admin", false, ""},
        {"role.vault.overrides.update", "identity.admin", false, ""},
        {"role.vault.overrides.remove", "identity.admin", false, ""},
        {"group.member.add", "identity.admin", false, ""},
        {"group.member.remove", "identity.admin", false, ""},
        {"group.remove", "identity.admin", false, ""},
        // secrets: family-wide
        {"storage.apiKey.add", "secrets", false, ""},
        {"storage.apiKey.update", "secrets", false, ""},
        {"storage.apiKey.remove", "secrets", false, ""},
        {"email.provider.secret.set", "secrets", false, ""},
        {"s3.gateway.credentials.create", "secrets", false, ""},
        {"s3.gateway.credentials.scope.update", "secrets", false, ""},
        {"s3.gateway.credentials.upstream.set", "secrets", false, ""},
        {"s3.gateway.credentials.roles.assign", "secrets", false, ""},
        {"s3.gateway.credentials.roles.revoke", "secrets", false, ""},
        {"s3.gateway.credentials.roles.overrides.add", "secrets", false, ""},
        {"s3.gateway.credentials.roles.overrides.remove", "secrets", false, ""},
        {"s3.gateway.credentials.defaultRole.set", "secrets", false, ""},
        {"s3.gateway.credentials.defaultRole.clear", "secrets", false, ""},
        {"s3.gateway.credentials.defaultRole.overrides.add", "secrets", false, ""},
        {"s3.gateway.credentials.defaultRole.overrides.remove", "secrets", false, ""},
        {"upstream.admin.enable", "secrets", false, ""},
        // settings: family-wide, any section (auth.webauthn and auth.mfa, sharing, websocket_server, ...)
        {"settings.update", "settings", false, ""},
        {"email.config.update", "settings", false,
         "the email sections of settings.update; on a full-access paired device connected directly only for a new "
         "email.resend.endpoint (its own session confirms the rest)"},
        {"setup.guide.answer", "settings", false,
         "an answer that is a setting; on a full-access paired device connected directly only one that weakens the sign-in "
         "policy, changes passkeys, or keeps deleted vaults or the audit trail for less time (its own session confirms the "
         "rest). Opening the device port to other computers asks device.trust instead. "
         "How long the trash keeps files always asks, as in trash.server.set, and data.destroy when files in it would go"},
        {"setup.guide.recommended", "settings", false,
         "on a full-access paired device connected directly only to turn passkeys on (its own session confirms the rest)"},
        {"settings.change.save", "settings", false,
         "as setup.guide.answer for the whole server; for one vault only data.destroy, when files in its trash would go"},
        {"settings.change.undo", "settings", false, "as settings.change.save, for the setting that comes back"},
        // data.destroy: target-bound, single use
        {"storage.vault.remove", "data.destroy", kTarget, ""},
        {"mirror.cancel", "data.destroy", kTarget, "with remove_copy on a mirror that has begun, or removing an orphaned copy"},
        {"mirror.opaque.end", "data.destroy", kTarget,
         "with remove_copy on an accepted copy (bound to the link): the other server deletes the ciphertext it holds; "
         "never on a full-access paired device connected directly (its own session confirms it)"},
        {"mirror.opaque.remove", "data.destroy", kTarget,
         "bound to the link: the copy held here is deleted; never on a full-access paired device connected directly "
         "(its own session confirms it)"},
        {"mirror.opaque.retain", "data.destroy", kTarget,
         "when it turns a copy held here to discard at the end of its retention (bound to the link)"},
        {"mirror.opaque.retain_default.set", "data.destroy", kTarget,
         "when it turns a linked server's copies held here to discard at the end of their retention (bound to the "
         "linked server)"},
        {"mirror.retain", "data.destroy", kTarget,
         "when it turns an orphaned mirror held here to discard at the end of its retention (bound to the vault)"},
        {"mirror.retain_default.set", "data.destroy", kTarget,
         "when it turns a linked server's mirrors held here to discard at the end of their retention (bound to the "
         "linked server)"},
        {"mirror.takeover", "data.destroy", kTarget,
         "bound to the vault: the old core's changes this server never received are left to the merge when it returns"},
        {"recovery.point.delete", "data.destroy", kTarget, ""},
        {"trash.empty", "data.destroy", kTarget, "with confirm (bound to the vault)"},
        {"trash.keep.set", "data.destroy", kTarget, "when files stay for less time or in less room than now (bound to the vault)"},
        {"trash.server.set", "data.destroy", kTarget, "when files in the trash would go; else settings"},
        {"vault.recovery.suspend", "data.destroy", kTarget, ""},
        {"vault.recovery.update", "data.destroy", kTarget,
         "when the provider would delete history sooner (the accepted recovery_retention_shorten of a provider retention, "
         "or Backblaze B2 mode off on a bucket that keeps history)"},
        {"upstream.bucket.cleanup", "data.destroy", kTarget, ""},
        {"vault.layout.cleanup", "data.destroy", kTarget, "with confirm (the dry run never asks)"},
        {"upstream.bucket.unprotect", "data.destroy", kTarget, "when the bucket is protected"},
        {"upstream.bucket.lifecycle.set", "data.destroy", kTarget,
         "when the rule makes the provider delete data or shortens the recovery history (the accepted "
         "destructive_lifecycle)"},
    };
    std::ranges::sort(out, {}, &WsStepUp::command);
    if (const auto dup = std::ranges::adjacent_find(out, {}, &WsStepUp::command); dup != out.end())
        throw std::logic_error("step-up table lists " + dup->command + " twice");
    return out;
}

}
