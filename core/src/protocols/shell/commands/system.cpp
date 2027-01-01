#include "protocols/shell/commands/all.hpp"
#include "db/query/fs/LocalSpace.hpp"
#include "db/query/sync/BucketRule.hpp"
#include "db/query/vault/Vault.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "runtime/Deps.hpp"
#include "stats/model/SystemHealth.hpp"
#include "sync/Outside.hpp"
#include "trash/Room.hpp"
#include "units/Size.hpp"
#include "usage/include/UsageManager.hpp"

#include <version.h>

#include <cstdint>
#include <ctime>
#include <exception>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace vh::protocols::shell::commands {

namespace {

CommandResult handleHelp(const CommandCall&) { return usage(); }

CommandResult handleVersion(const CommandCall&) {
    return {0, "Vaulthalla v" + std::string(VH_VERSION), ""};
}

// healthy -> 0, degraded -> 1, critical -> 2 (monitoring-plugin convention), so scripts can act on `vh status`.
int statusExitCode(const stats::model::SystemHealthStatus status) {
    switch (status) {
        case stats::model::SystemHealthStatus::Healthy: return 0;
        case stats::model::SystemHealthStatus::Critical: return 2;
        case stats::model::SystemHealthStatus::Degraded:
        default: return 1;
    }
}

std::string renderDepsCoreReady(const stats::model::HealthSummary& summary) {
    std::ostringstream out;
    out << summary.depsReady << "/" << summary.depsTotal << " ready";
    return out.str();
}

// What the health finding system.storage.low_disk says. Like the limits below it changes no status: every service runs.
std::string diskWarning() {
    try {
        const auto state = ::vh::trash::diskState();
        return state ? ::vh::trash::describe(*state) : std::string{};
    } catch (const std::exception&) {   // vh status answers without the database too
        return {};
    }
}

std::map<std::uint32_t, std::string> vaultNames() {
    try {
        return db::query::vault::Vault::names();
    } catch (const std::exception&) {
        return {};
    }
}

// "photos" in quotes, as the health findings have it, or its number.
std::string vaultNamed(const std::uint32_t id, const std::map<std::uint32_t, std::string>& names) {
    const auto it = names.find(id);
    return it == names.end() ? std::to_string(id) : "\"" + it->second + "\"";
}

// What the health finding system.storage.outside_changes says, an event per line.
std::vector<std::string> outsideChanges(const std::map<std::uint32_t, std::string>& names) {
    std::vector<std::string> out;
    try {
        for (const auto& e : ::vh::sync::outside::pressing())
            out.push_back(::vh::sync::outside::describe(e, vaultNamed(e.vault_id, names), std::time(nullptr)));
    } catch (const std::exception&) {
        out.clear();
    }
    return out;
}

// Nothing when the database doesn't answer: the snapshot says that.
std::vector<db::query::fs::LocalSpace::Unmet> localLimitsUnmet() {
    try {
        return db::query::fs::LocalSpace::unmet();
    } catch (const std::exception&) {
        return {};
    }
}

struct BucketFindings {
    std::vector<uint32_t> stopped, joined;
    std::vector<db::query::sync::BucketRule::Finding> held, unsent;
};
BucketFindings bucketFindings() {
    using Rule = db::query::sync::BucketRule;
    try {
        return {.stopped = Rule::stoppedVaults(), .joined = Rule::joinedVaults(), .held = Rule::held(), .unsent = Rule::toldUnsent()};
    } catch (const std::exception&) {
        return {};
    }
}

CommandResult handleStatus(const CommandCall& call) {
    if (hasKey(call, "help") || hasKey(call, "h"))
        return usage(call.constructFullArgs());

    // The snapshot owns severity (an unreachable database is critical there), so `vh status` and the web's
    // stats.system.health agree.
    const auto health = stats::model::SystemHealth::snapshot();
    const auto overall = health.overallStatus;

    std::ostringstream out;
    out << "vh status: " << stats::model::to_string(overall) << "\n";
    out << "database:\n";
    if (!health.database) out << "  reachable: NO (database pool is not initialized)\n";
    else if (health.database->reachable) out << "  reachable: yes (" << health.database->probeLatencyMs << " ms round trip)\n";
    else out << "  reachable: NO (" << health.database->probeError << ", after " << health.database->probeLatencyMs << " ms)\n";
    out << "runtime manager:\n";
    out << "  all services running: " << yesNo(health.runtime.allRunning) << "\n";
    out << "  service count: " << health.runtime.serviceCount << "\n";
    for (const auto& s : health.runtime.services) {
        out << "  - " << s.entryName << " (" << s.serviceName << "): "
            << (s.running ? "running" : "stopped");
        if (s.interrupted) out << " [interrupt requested]";
        out << "\n";
    }

    out << "protocol service:\n";
    out << "  running: " << yesNo(health.protocols.running) << "\n";
    out << "  io context initialized: " << yesNo(health.protocols.ioContextInitialized) << "\n";
    out << "  websocket: configured=" << yesNo(health.protocols.websocketConfigured)
        << ", ready=" << yesNo(health.protocols.websocketReady) << "\n";
    out << "  http preview: configured=" << yesNo(health.protocols.httpPreviewConfigured)
        << ", ready=" << yesNo(health.protocols.httpPreviewReady) << "\n";

    out << "s3 gateway:\n";
    out << "  running: " << yesNo(health.s3Gateway.running) << "\n";
    out << "  configured: " << yesNo(health.s3Gateway.configured)
        << ", ready=" << yesNo(health.s3Gateway.ready) << "\n";
    out << "  endpoint: " << health.s3Gateway.host << ":" << health.s3Gateway.port << "\n";
    out << "  sessions: active=" << health.s3Gateway.activeSessions
        << ", requests=" << health.s3Gateway.totalRequests
        << ", failed=" << health.s3Gateway.failedRequests << "\n";

    if (!health.vaultsUnavailable.empty()) {
        out << "vaults unavailable (their data can't be read on this host):\n";
        for (const auto& v : health.vaultsUnavailable)
            out << "  - " << v.vaultName << " (ID " << v.vaultId << "): " << v.reason << " — " << v.detail << "\n";
        out << "  check: vh vault keys status all; restore keys: vh vault keys import <vault> --file <export.json>\n";
    }

    if (!health.vaultsRecoveryMaterialMissing.empty()) {
        out << "vaults without recovery material (recovery_material_missing: losing this host's database or TPM would "
               "lose them):\n";
        for (const auto& v : health.vaultsRecoveryMaterialMissing)
            out << "  - " << v.vaultName << " (ID " << v.vaultId << ")\n";
        out << "  fix: vh vault keys recipient add <vault> --public-key <key from vh-recovery kit create>, or vh vault "
               "keys export <vault>\n";
    }

    if (!health.vaultsManifestUnpublishable.empty()) {
        out << "vaults whose encrypted manifest can't be published on their bucket (their sync stalls):\n";
        for (const auto& v : health.vaultsManifestUnpublishable)
            out << "  - " << v.vaultName << " (ID " << v.vaultId << "): " << v.reason << " — " << v.detail << "\n";
        out << "  check: vh vault storage probe <vault>\n";
    }

    if (!health.remoteAttachFailed.empty()) {
        out << "vaults whose remote attach failed (still local and untouched):\n";
        for (const auto& v : health.remoteAttachFailed)
            out << "  - " << v.vaultName << " (ID " << v.vaultId << "): " << v.detail << "\n";
        out << "  resume: vh vault remote attach <vault> --api-key <key> --bucket <bucket>, or vh vault remote abort "
               "<vault> --confirm <name>\n";
    }
    if (!health.remoteAttachesUnfinished.empty())
        out << "remote attaches running: " << health.remoteAttachesUnfinished.size() << " (vh vault remote status all)\n";
    if (!health.remoteDetachFailed.empty()) {
        out << "vaults whose remote detach, or the removal of a bucket, failed (they keep the bucket and sync as before):\n";
        for (const auto& v : health.remoteDetachFailed)
            out << "  - " << v.vaultName << " (ID " << v.vaultId << "): " << v.detail << "\n";
        out << "  resume: the same vh vault remote detach or remove again, or vh vault remote abort <vault> --confirm <name>\n";
    }
    for (const auto* list : {&health.vaultsRemoteRestricted, &health.vaultsRemoteUnavailable}) {
        if (list->empty()) continue;
        out << (list == &health.vaultsRemoteRestricted
                    ? "vaults whose remote is read-only (nothing is uploaded, deleted or published; local changes wait):\n"
                    : "vaults whose remote is unavailable (no request to the bucket; remote-only files fail):\n");
        bool lift = false, resume = false;
        for (const auto& v : *list) {
            (v.paused ? resume : lift) = true;
            out << "  - " << v.vaultName << " (ID " << v.vaultId << (v.remote.empty() ? "" : ", remote " + v.remote) << ")"
                << (v.reason.empty() ? "" : ": " + v.reason) << (v.setBy.empty() ? "" : " — set by " + v.setBy) << "\n";
        }
        if (lift) out << "  lift: vh vault remote access <vault> --set full\n";
        if (resume) out << "  resume a paused one: vh vault remote set <vault> <remote> --resume\n";
    }
    const auto names = health.database && health.database->reachable ? vaultNames() : std::map<std::uint32_t, std::string>{};
    if (const auto unmet = health.database && health.database->reachable ? localLimitsUnmet()
                                                                          : std::vector<db::query::fs::LocalSpace::Unmet>{};
        !unmet.empty()) {
        out << "vaults with more on this server's disk than their limit (nothing is at risk; what stays may not be freed):\n";
        for (const auto& v : unmet)
            out << "  - vault " << vaultNamed(v.vault_id, names) << ": " << ::vh::units::sizeText(v.bytes) << " with a limit of "
                << ::vh::units::sizeText(v.limit) << "\n";
        out << "  see what stays and why: vh fs free <vault> /\n";
    }
    const auto buckets = health.database && health.database->reachable ? bucketFindings() : BucketFindings{};
    if (!buckets.stopped.empty()) {
        out << "buckets that aren't the ones their vaults knew (syncing stopped, nothing was removed here):\n";
        for (const auto v : buckets.stopped) out << "  - vault " << vaultNamed(v, names) << "\n";
        out << "  upload everything again, or disconnect the bucket: vh vault sync bucket <vault>\n";
    }
    if (!buckets.held.empty()) {
        out << "vaults with files that wait and aren't sent to their bucket:\n";
        for (const auto& v : buckets.held) out << "  - vault " << vaultNamed(v.vault_id, names) << ": " << v.files << " file(s)\n";
        out << "  see which and why: vh vault sync bucket <vault>\n";
    }
    for (const auto& v : buckets.unsent)
        out << "vault " << vaultNamed(v.vault_id, names) << ": " << v.files << " file(s) (" << ::vh::units::sizeText(v.bytes)
            << ") were never sent to the bucket. They are being uploaded now.\n";
    for (const auto v : buckets.joined)
        out << "vault " << vaultNamed(v, names) << ": another server joined it. What is changed or deleted there happens here, too; what it deletes "
               "goes to the trash. See which: vh vault sync info " << v << "\n";
    if (const auto changes = health.database && health.database->reachable ? outsideChanges(names) : std::vector<std::string>{}; !changes.empty()) {
        out << "changed in a bucket, not through Vaulthalla:\n";
        for (const auto& line : changes) out << "  - " << line << "\n";
        out << "  decide which versions stay: vh vault sync outside\n";
    }
    if (const auto disk = health.database && health.database->reachable ? diskWarning() : std::string{}; !disk.empty())
        out << "disk: " << disk << "\n  see what the trash takes: vh trash server\n";
    if (health.cloudAccountKey)
        out << "account recovery key (" << health.cloudAccountKey->issue << "): " << health.cloudAccountKey->detail << "\n";
    if (!health.remoteDetachesUnfinished.empty())
        out << "remote detaches or removals running: " << health.remoteDetachesUnfinished.size() << " (vh vault remote status all)\n";

    if (health.database) {
        const auto& pool = *health.database;
        out << "database pool:\n";
        out << "  connections: size=" << pool.poolSize << ", idle=" << pool.idle << ", in use=" << pool.inUse
            << ", broken idle=" << pool.brokenIdle << "\n";
        out << "  reconnects: ok=" << pool.reconnects << ", failed=" << pool.reconnectFailures
            << " (consecutive=" << pool.consecutiveReconnectFailures << ")"
            << ", acquire timeouts=" << pool.acquireTimeouts << "\n";
    }

    out << "deps sanity:\n";
    out << "  core deps: " << renderDepsCoreReady(health.summary) << "\n";
    out << "  mount: " << health.deps.fuseMount << " -> " << health.deps.mountState;
    if (health.deps.mountState == "mounted") out << " (" << health.deps.mountBackend << ", isolation " << health.deps.mountIsolation << ")";
    if (!health.deps.mountDetail.empty()) out << " — " << health.deps.mountDetail;
    out << "\n";
    if (health.deps.fuseMount != "disabled")
        out << "  fuse session: " << (health.deps.fuseSession ? "present" : "missing") << "\n";
    out << "  secrets backend: " << health.deps.secretsBackend << " (" << health.deps.secretsPosture
        << (health.deps.secretsPosture == "hardware" ? "" : health.deps.secretsPosture == "software"
                ? ": swtpm, no hardware binding" : health.deps.secretsPosture == "development"
                ? ": plain files, no hardware binding" : "") << ")\n";
    out << "  secrets policy: " << health.deps.secretsPolicy << " (" << health.deps.secretsPcrBound
        << " sealed secret(s) bound to TPM PCR 7)\n";
    if (!health.deps.secretsWarning.empty())
        out << "  WARNING: " << health.deps.secretsWarning << "\n";
    if (health.shell.adminUidBound) {
        out << "  shell admin uid bound: " << yesNo(*health.shell.adminUidBound);
        if (!*health.shell.adminUidBound) out << " (setup advisory)";
        out << "\n";
    }

    return {statusExitCode(overall), out.str(), ""};
}

}

void registerSystemCommands(const std::shared_ptr<Router>& r) {
    const auto usageManager = runtime::Deps::get().shellUsageManager;
    r->registerCommand(usageManager->resolve("help"), handleHelp);
    r->registerCommand(usageManager->resolve("version"), handleVersion);
}

void registerStatusCommands(const std::shared_ptr<Router>& r) {
    const auto usageManager = runtime::Deps::get().shellUsageManager;
    r->registerCommand(usageManager->resolve("status"), handleStatus);
}

}
