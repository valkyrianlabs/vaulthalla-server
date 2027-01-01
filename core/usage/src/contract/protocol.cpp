// The ws protocol's capability registry and version negotiation (WsProtocol.hpp). Append-only: a capability, once
// released, keeps its name and stays listed while the protocol lasts (tools/contracts/protocol_compat.py refuses a
// removal against the frozen baseline).

#include "WsProtocol.hpp"

#include <algorithm>
#include <stdexcept>

namespace vh::contract {

std::vector<Capability> capabilities() {
    std::vector<Capability> out{
        {.name = "auth.step_up",
         .since = "1.22.0",
         .description = "Sensitive commands (their contract entries carry step_up: <family>) may answer ERROR "
                        "step_up_required {family, target, methods, max_age_seconds}; a web session confirms with "
                        "auth.stepup.begin and auth.stepup.finish and resends the request. Paired devices and agents "
                        "can't step up; routine device commands never ask (#359)."},
        {.name = "cloud.account_key",
         .since = "1.23.0",
         .description = "A linked server pins its account's recovery key (cloud.key.status, .confirm, .refresh; "
                        "cloud.link.status) and adds it as a recovery recipient (vault.keys.recipients.add "
                        "{account_key: true})."},
        {.name = "cloud.recovery_policy_confirmation",
         .since = "1.33.0",
         .description = "A paired administrator can confirm the exact waiting recovery policy on this deployment "
                        "with cloud.key.policy.confirm."},
        {.name = "cloud.storage.managed_remotes",
         .since = "1.23.0",
         .description = "A linked server keeps vaults in managed storage: new vaults may be attached to it "
                        "automatically (cloud.storage.status, .switch, .offer.accept, .offer.decline, .rotate, "
                        ".new_vaults, .billing.handoff). Whether it is available is runtime state "
                        "(cloud.storage.status `available`)."},
        {.name = "cloud.storage.enrollment_requests",
         .since = "1.33.0",
         .description = "Managed storage is turned on by a native authority: the web console's cloud.storage.switch "
                        "on, .offer.accept and .new_vaults on record enrollment requests (cloud.storage.status "
                        "`requests`), which `vh cloud storage approve` or a paired device authorizes "
                        "through cloud.storage.request.approve. The standing policy for new vaults is off for new "
                        "configurations and records its consent against the pinned account key "
                        "(cloud.storage.status `new_vaults_state`, `new_vaults_policy`)."},
        {.name = "cloud.storage.enrollment_device_approval",
         .since = "1.33.0",
         .description = "A paired device signs an approval or cancellation for the exact pending managed-storage "
                        "request. The local vh CLI uses the host user's permissions."},
        {.name = "cloud.relay",
         .since = "1.23.0",
         .description = "A linked server can keep an outbound connection to the cloud relay, switched by a "
                        "super admin (cloud.relay.status, .enable, .disable). Browsers reach it through relayed streams "
                        "on the device listener, pair like a device (device.pairing.pending `via`, device.list "
                        "`paired_via`) and are held to the read-only set (data.code relay_read_only)."},
        {.name = "device.endpoints",
         .since = "1.20.0",
         .description = "ws device.endpoints answers a paired device with where the listener can be reached; "
                        "device.pairing.open carries node_id, server_spki_sha256 and endpoints; device.remote.status "
                        "carries diagnostics (docs/reference/transfer-protocol.md §1)."},
        {.name = "device.lanes.download",
         .since = "1.16.0",
         .description = "The device listener serves GET/HEAD /download/content (Range, conditional requests) as the "
                        "device's user."},
        {.name = "device.lanes.preview",
         .since = "1.16.0",
         .description = "The device listener serves /preview (thumbnails and rich previews) as the device's user."},
        {.name = "device.lanes.upload",
         .since = "1.16.0",
         .description = "The device listener serves the /upload session lane (create, PUT, finish) as the device's "
                        "user."},
        {.name = "device.lanes.transfer",
         .since = "1.20.0",
         .description = "The device listener serves GET /transfer/probe, POST /transfer/sink and GET "
                        "/transfer/source (throughput calibration, nothing stored; transfer-protocol.md §4)."},
        {.name = "device.mcp",
         .since = "1.16.0",
         .description = "The device listener serves remote MCP (JSON-RPC over POST /mcp) as the device's user."},
        {.name = "device.scope",
         .since = "1.23.0",
         .description = "A pairing may carry a scope (read, write or destructive; absent = destructive, as before): "
                        "device.pair.request `scope` asks, device.pairing.approve `scope` decides (equal or narrower "
                        "than what was asked), device.list shows it, device.scope.set changes it. A scoped device runs "
                        "only commands within it (every ws command declares an `effect`) and answers device_scope "
                        "otherwise; its /mcp and HTTP lanes are held to it too."},
        {.name = "device.server.identity",
         .since = "1.16.0",
         .description = "A paired device can read the server key's pin (SPKI SHA-256) over its own session "
                        "(device.server.identity)."},
        {.name = "diag.failures",
         .since = "1.46.0",
         .description = "Why something failed, as data (Failure: step, code, cause, whether a retry can help, the provider's answer): on "
                        "sync runs with their failed_operations, on recent_operation_errors, on sync_state and on the subjects of health "
                        "findings."},
        {.name = "diag.fixes",
         .since = "1.46.0",
         .description = "The server fixes known causes of sync trouble by itself, once per incident, or offers the fix: fixes on each health "
                        "finding, fixed_recently, events of kind fix in health.events.list, diag.rules.list, diag.fix.apply and the settings "
                        "fixes.*."},
        {.name = "diag.likely",
         .since = "1.46.0",
         .description = "Each health finding carries its likely causes (HealthLikely): at most three, with a confidence of \"likely\" or "
                        "\"possible\", what was recorded that speaks for each, and the first place to look."},
        {.name = "email.settings.device",
         .since = "1.44.0",
         .description = "A full-access paired device connected directly changes the server's email settings on its own "
                        "session (email.config.update), with no approval; only a new email.resend.endpoint still answers "
                        "step_up_required. Without it, a device needs an approval in the web console for all of them."},
        {.name = "errors.unknown_command_code",
         .since = "1.19.0",
         .description = "An unknown command on a web or device session answers ERROR with data.code "
                        "\"unknown_command\" (the text stays \"Unknown command\")."},
        {.name = "fs.entry.content_version",
         .since = "1.17.0",
         .description = "fs.metadata and fs.dir.list entries carry content_version, equal to the /download/content "
                        "ETag."},
        {.name = "fs.entry.metadata_version",
         .since = "1.17.0",
         .description = "fs.metadata and fs.dir.list entries carry metadata_version, which changes on rename and "
                        "move."},
        {.name = "fs.entry.stable_id",
         .since = "1.17.0",
         .description = "An entry keeps its id across rename and move (ws, FUSE), children of a moved folder "
                        "included."},
        {.name = "health.drilldown",
         .since = "1.46.0",
         .description = "From a finding to its records: stats.vault.sync.runs pages through a vault's recorded sync runs; "
                        "recent_operation_errors carry id, and a health subject about a failed operation record_id; a sync_failed event of "
                        "health.events.list has its run's id, run_id; the trends have the "
                        "series operations_failed, and min, avg and max on each point (design/health/findings.md §2e)."},
        {.name = "health.evidence",
         .since = "1.46.0",
         .description = "Each health finding says why: evidence (the numbers and limits that raised it), subjects (which "
                        "vaults, pools or services), opened_at, opened_count_7d, an explanation and remedies of kind shell; "
                        "and health.events.list answers what happened in a range of time (design/health/findings.md §2a-2d)."},
        {.name = "health.findings",
         .since = "1.28.0",
         .description = "Health findings carry a state operators set (health.findings.list; health.finding."
                        "acknowledge, .silence and .unsilence with admin.stats.manage), and stats.dashboard.overview "
                        "and .severity answer unattended_error_count and unattended_warning_count: the counts "
                        "without acknowledged and silenced findings (design/health/findings.md)."},
        {.name = "health.push",
         .since = "1.28.0",
         .description = "health.subscribe / health.unsubscribe and the unsolicited health.changed event (the status, "
                        "the counts and a revision; no findings) whenever the findings or their state change "
                        "(design/health/findings.md §6). Without it, poll stats.dashboard.severity."},
        {.name = "http.upload.content",
         .since = "1.17.0",
         .description = "PUT /upload/content: a streaming conditional create (If-None-Match) or replace (If-Match) "
                        "on the web and device listeners."},
        {.name = "http.upload.resumable",
         .since = "1.20.0",
         .description = "Resumable uploads under /upload/sessions (create, status, idempotent parts at any offset, "
                        "finish, cancel) on the web and device listeners, shares included "
                        "(docs/reference/transfer-protocol.md)."},
        {.name = "packages.v1",
         .since = "1.43.0",
         .description = "Packages (design/sharing/packages.md): files and folders of one vault put together for one person. "
                        "package.options, .list, .get, .create, .update, .pause, .resume, .end, .delete, .link and "
                        ".link.replace in signed-in sessions; package.public.open, .code and .confirm for the recipient's "
                        "page; GET /download/package."},
        {.name = "ws.envelope.optional_payload",
         .since = "1.16.0",
         .description = "A request frame without `payload` reads as {} (daemons before 1.16 refused it)."},
        {.name = "lockbox.v1",
         .since = "1.30.0",
         .description = "Lockbox, one-time sealed credential requests (design/core/lockbox.md): lockbox.create, "
                        ".list, .get, .collect, .purge, .revoke and .delete in signed-in console and device sessions, "
                        "the lockbox.changed push, and the /ws/lockbox socket for the public /lockbox page "
                        "(lockbox.public.open and .submit only). Clients show the feature only when it is present."},
        {.name = "auth.identity_check",
         .since = "1.31.0",
         .description = "Identity checks before protected vaults open (design/core/identity-gates.md): a vault's "
                        "contents may answer step_up_required {family: identity, vault_id}; a web session answers with "
                        "auth.stepup.begin/finish family identity, a paired device with device.approval.challenge or "
                        ".request family identity, and the whole sign-in is verified for "
                        "auth.identity_check.idle_seconds. auth.identity.status, auth.identity.lock, auth.stepup.cancel, "
                        "vault.identity.status and vault.identity.set; vaults carry identity_check. Agents are refused "
                        "(identity_check_required_person)."},
        {.name = "sync.bucket_rule",
         .since = "1.44.0",
         .description = "A vault and its bucket follow each other (.claude/context/bucket-rule.md): the conflict policy auto, "
                        "RemoteSyncPolicy.list_every_seconds, sync.bucket.get, sync.bucket.resend and "
                        "SyncRemoteParity.bucket_changes."},
        {.name = "sync.outside",
         .since = "1.44.0",
         .description = "Smart versioning (.claude/context/outside-changes.md): what was changed in a bucket without Vaulthalla, and the "
                        "versions the server kept of it. sync.outside.list, .files, .decide and .hold."},
        {.name = "vaults.hybrid",
         .since = "1.44.0",
         .description = "The sync strategy hybrid: each file and folder at the top of a vault is stored on disk or in the cloud "
                        "(.claude/context/hybrid-vaults.md). fs.store.set, FsEntry.store and leaving, FsKeepView.store, "
                        "FsLocalStatus.hybrid, sync.hybrid.review and sync.hybrid.convert."},
        {.name = "setup.guide",
         .since = "1.44.0",
         .description = "The first-time setup guide: setup.guide.get, .state, .answer, .recommended and .update. A "
                        "full-access paired device connected directly saves its answers on its own session, with no "
                        "approval; an answer that weakens the sign-in policy, changes passkeys or opens the device port "
                        "still answers step_up_required. Scoped devices are refused."},
        {.name = "settings.change",
         .since = "1.44.0",
         .description = "Changing one setting step by step: settings.change.get, .question, .review, .save and .undo, for the "
                        "whole server (the setup guide's questions) or one vault. Rights and confirmations are those of the "
                        "setting that changes. Scoped devices are refused."},
        {.name = "share.transfers",
         .since = "1.44.0",
         .description = "What became of downloads through share links and packages (design/sharing/transfers.md): share.transfer.list, "
                        "share.transfer.notices with the unsolicited share.transfer.noticed event, `transfers` and `notify` of "
                        "ShareLink and Package."},
        {.name = "sync.progress",
         .since = "1.44.0",
         .description = "Live sync progress and parity: sync.progress.get, .subscribe and .unsubscribe with the unsolicited "
                        "sync.progress.changed event, sync.parity.get and sync.parity.missing (design/sync/progress.md). "
                        "Without it, vault.remote.list has each bucket's last pass and what a filling one still lacks."},
    };
    std::ranges::sort(out, {}, &Capability::name);
    if (const auto dup = std::ranges::adjacent_find(out, {}, &Capability::name); dup != out.end())
        throw std::logic_error("capability " + dup->name + " is declared twice");
    return out;
}

std::vector<std::string> capabilityNames() {
    std::vector<std::string> out;
    for (auto& c : capabilities()) out.push_back(std::move(c.name));
    return out;
}

std::optional<int> negotiateProtocol(const std::optional<int> clientMin, const std::optional<int> clientMax) {
    if (!clientMin && !clientMax) return kProtocolMin;
    const int version = std::min(kProtocolVersion, clientMax.value_or(kProtocolVersion));
    if (version < std::max(kProtocolMin, clientMin.value_or(kProtocolMin))) return std::nullopt;
    return version;
}

}
