#include "health/Catalog.hpp"

#include <algorithm>
#include <utility>

namespace vh::health {

namespace {

Remedy open(std::string label, std::string href) {
    return {.id = "open", .label = std::move(label), .kind = "open", .href = std::move(href)};
}

FindingClass cls(std::string code, std::string cardId, std::string title, std::string maxSeverity, const bool notifies,
                 std::vector<Remedy> remedies) {
    return {.code = std::move(code),
            .cardId = std::move(cardId),
            .title = std::move(title),
            .maxSeverity = std::move(maxSeverity),
            .notifies = notifies,
            .remedies = std::move(remedies)};
}

// The console's pages (DashboardOverview.cpp, dashboardOverviewDescriptors). Desktop maps them to its own sections.
constexpr auto kRuntime = "/health/runtime";
constexpr auto kFilesystem = "/health/filesystem#fuse";
constexpr auto kStorage = "/health/storage#storage-backend";
constexpr auto kTrash = "/health/storage#trash";
constexpr auto kDatabase = "/health/storage#database";
constexpr auto kRetention = "/health/storage#retention";
constexpr auto kOperations = "/health/activity#operation-queue";
constexpr auto kSpend = "/cost#spend";
constexpr auto kCostAlerts = "/cost#budget-alerts";
constexpr auto kOverrides = "/cost#overrides";
constexpr auto kPricingSettings = "/settings#pricing";
constexpr auto kMirrors = "/linked-servers/mirrors#opaque-copies";
constexpr auto kApiKeys = "/credentials";

std::vector<FindingClass> build() {
    // `notifies`: every error, and the warnings that mean something is wrong or waits on a person. A warning that
    // describes normal work does not interrupt anyone: queued or active work is raised by every upload.
    std::vector<FindingClass> all{
        cls("system.health.unhealthy", "system.health", "The server is not healthy", "error", true,
            {open("Open system health", std::string(kRuntime) + "#system-health")}),
        cls("system.health.fuse_missing", "system.health", "The filesystem is not mounted", "warning", true,
            {open("Open system health", std::string(kRuntime) + "#system-health")}),
        cls("system.threadpools.pressured", "system.threadpools", "Worker pools are under pressure", "warning", false,
            {open("Open thread pools", std::string(kRuntime) + "#thread-pools")}),
        cls("system.threadpools.saturated", "system.threadpools", "Worker pools are saturated", "error", true,
            {open("Open thread pools", std::string(kRuntime) + "#thread-pools")}),
        cls("system.threadpools.degraded", "system.threadpools", "A worker pool is degraded", "error", true,
            {open("Open thread pools", std::string(kRuntime) + "#thread-pools")}),
        cls("system.connections.unauthenticated_critical", "system.connections",
            "Unauthenticated connections are piling up", "error", true,
            {open("Open connections", std::string(kRuntime) + "#connections")}),
        cls("system.connections.unknown", "system.connections", "Connection state is unavailable", "warning", false,
            {open("Open connections", std::string(kRuntime) + "#connections")}),
        cls("system.fuse.error_rate_high", "system.fuse", "Filesystem errors are high", "error", true,
            {open("Open the filesystem", kFilesystem)}),
        cls("system.fuse.error_rate_elevated", "system.fuse", "Filesystem errors are elevated", "warning", true,
            {open("Open the filesystem", kFilesystem)}),
        cls("system.storage.error_vaults", "system.storage", "A vault's storage is in error", "error", true,
            {open("Open storage", kStorage)}),
        cls("system.storage.degraded_vaults", "system.storage", "A vault's storage is degraded", "warning", true,
            {open("Open storage", kStorage)}),
        cls("system.storage.sync_failing", "system.storage", "A vault keeps failing to sync", "error", true,
            {open("Open storage", kStorage)}),
        // storage/BucketAhead.hpp: a server restored from an older backup, or a second one with a copy of its database.
        cls("system.storage.bucket_ahead", "system.storage", "A bucket is newer than this server", "error", true,
            {open("Open storage", kStorage)}),
        // The rule for bucket vaults (.claude/context/bucket-rule.md, migration 211).
        cls("system.storage.bucket_stopped", "system.storage", "A bucket isn't the one its vault knew", "error", true,
            {open("Open storage", kStorage)}),
        cls("system.storage.files_unsent", "system.storage", "Files wait and aren't sent", "warning", false,
            {open("Open storage", kStorage)}),
        cls("system.storage.never_sent", "system.storage", "Files are sent to their bucket for the first time", "warning", false,
            {open("Open storage", kStorage)}),
        // remote_manifest_state.joined_at (migration 215), for a week.
        cls("system.storage.server_joined", "system.storage", "Another server joined a vault", "warning", false,
            {open("Open storage", kStorage)}),
        // trash/Room.hpp: less of the disk is free than trash.low_space, or trash went early for it within a day; an error
        // once new files are refused (disk.keep_free).
        cls("system.storage.low_disk", "system.storage", "This server is low on disk space", "error", true,
            {open("Open storage", kTrash)}),
        // sync/Outside.hpp: somebody changed much of a bucket without Vaulthalla, or what this server kept of it has an end.
        cls("system.storage.outside_changes", "system.storage", "Files were changed outside Vaulthalla", "warning", true,
            {open("Open sync", "/sync")}),
        // vault/LocalSpace.hpp: the vault keeps more on this disk than its limit, since what stays may not go.
        cls("system.storage.local_limit_unmet", "system.storage", "A vault's local limit can't be met", "warning", false,
            {open("Open storage", kStorage)}),
        // file_lost (migration 211): a sync pass found files whose content is on no disk and in no bucket.
        cls("system.storage.files_lost", "system.storage", "Files are missing from their bucket", "error", true,
            {open("Open storage", kStorage)}),
        // vault/LocalSpaceMover.hpp: files stored in the cloud that can't leave the disk until somebody does something.
        cls("system.storage.cloud_stays", "system.storage", "Files can't leave this server's disk", "warning", false,
            {open("Open storage", kStorage)}),
        // #554 slice E2: accepted opaque copies (this server is the key owner) not current for more than a day; a
        // warning while publishing is retried, an error once one waits on a person.
        cls("system.storage.opaque_copy_behind", "system.storage", "An opaque copy has fallen behind", "error", true,
            {open("Open mirrored vaults", kMirrors)}),
        // #554 slice G1: an opaque copy (this server is the key owner) removed by its host's operator; until the row is
        // swept or a new copy of the vault is linked with that server.
        cls("system.storage.opaque_copy_removed", "system.storage", "An opaque copy was removed by its host", "error",
            true, {open("Open mirrored vaults", kMirrors)}),
        // IAM Roles Anywhere (.claude/context/aws-roles-anywhere.md): AWS refuses the temporary credentials of an API key
        // or SES email (a warning while the last session still works), and certificates about to run out.
        cls("system.storage.aws_credentials_failing", "system.storage", "Vaulthalla can't sign in to AWS", "error", true,
            {open("Open storage", kStorage)}),
        cls("system.storage.aws_certificate_expiring", "system.storage", "An AWS certificate is about to expire", "error",
            true, {open("Open storage", kStorage)}),
        cls("system.storage.aws_access_keys", "system.storage", "AWS access keys are in use", "warning", false,
            {open("Open API keys", kApiKeys)}),
        cls("system.storage.no_vaults", "system.storage", "No vault storage is available", "warning", true,
            {open("Open storage", kStorage)}),
        cls("system.db.disconnected", "system.db", "The database is unreachable", "error", true,
            {open("Open the database", kDatabase)}),
        cls("system.db.critical", "system.db", "The database is in a critical state", "error", true,
            {open("Open the database", kDatabase)}),
        cls("system.db.warning", "system.db", "The database needs attention", "warning", true,
            {open("Open the database", kDatabase)}),
        cls("system.retention.overdue", "system.retention", "Cleanup is overdue", "error", true,
            {open("Open retention", kRetention)}),
        cls("system.retention.warning", "system.retention", "Records are past their cleanup time", "warning", false,
            {open("Open retention", kRetention)}),
        cls("system.retention.unknown", "system.retention", "Retention state is unavailable", "warning", false,
            {open("Open retention", kRetention)}),
        cls("system.operations.stalled", "system.operations", "An operation or upload has stalled", "error", true,
            {open("Open the operation queue", kOperations)}),
        cls("system.operations.failed_recent", "system.operations", "Operations failed in the last day", "warning",
            true, {open("Open the operation queue", kOperations)}),
        cls("system.operations.active_work", "system.operations", "Work is queued or running", "warning", false,
            {open("Open the operation queue", kOperations)}),
        cls("system.pricing.blocked", "system.pricing_budget", "A budget blocked syncs", "error", true,
            {open("Open spend", kSpend)}),
        cls("system.pricing.warnings", "system.pricing_budget", "Budget warnings are waiting", "warning", true,
            {open("Review cost alerts", kCostAlerts)}),
        cls("system.pricing.vault_overage", "system.pricing_vaults", "A vault is heading over budget", "warning", true,
            {open("Open spend", kSpend)}),
        cls("system.pricing.critical_alerts", "system.pricing_alerts", "Critical budget alerts are waiting", "error",
            true, {open("Review cost alerts", kCostAlerts)}),
        cls("system.pricing.catalog", "system.pricing_catalog", "The price catalog needs attention", "warning", true,
            {open("Review cost alerts", kCostAlerts)}),
        // One per node (#547): an S3 upstream and no pricing source chosen; cleared by choosing one or by the
        // administrative switch. Waits on a person, so it notifies.
        cls("system.pricing.source_undecided", "system.pricing_catalog", "A pricing source has not been chosen",
            "warning", true, {open("Choose a pricing source", kPricingSettings)}),
        // This node's own price bot (#547 change 4), one each per node while it is needed. Each waits on a person.
        cls("system.pricing.price_bot_unavailable", "system.pricing_catalog", "This server's own price bot cannot run",
            "warning", true, {open("Open the price catalog", kPricingSettings)}),
        cls("system.pricing.price_bot_crashing", "system.pricing_catalog", "This server's own price bot keeps crashing",
            "warning", true, {open("Open the price catalog", kPricingSettings)}),
        cls("system.pricing.price_bot_config_refused", "system.pricing_catalog",
            "This server's own price bot refused its configuration", "warning", true,
            {open("Open the price catalog", kPricingSettings)}),
        cls("system.pricing.pending_overrides", "system.pricing_overrides", "Budget override requests are waiting",
            "warning", true, {open("Review override requests", kOverrides)}),
    };

    // stats::model::addUnexplainedFinding: a card whose check threw or gave no result. They interrupt nobody: most often
    // the database is away, which every card needs and system.db.disconnected already tells, once.
    const std::pair<std::string, std::vector<std::pair<const char*, const char*>>> unavailable[] = {
        {std::string(kRuntime) + "#system-health", {{"system.health", "System health"}}},
        {std::string(kRuntime) + "#thread-pools", {{"system.threadpools", "Worker pools"}}},
        {std::string(kRuntime) + "#connections", {{"system.connections", "Connections"}}},
        {kFilesystem, {{"system.fuse", "The filesystem"}}},
        {"/health/filesystem#fs-cache", {{"system.fs_cache", "The filesystem cache"}}},
        {"/health/filesystem#http-cache", {{"system.http_cache", "The preview cache"}}},
        {kStorage, {{"system.storage", "Storage"}}},
        {kDatabase, {{"system.db", "The database"}}},
        {kRetention, {{"system.retention", "Cleanup"}}},
        {kOperations, {{"system.operations", "The operation queue"}}},
        {kSpend, {{"system.pricing_budget", "Price budgets"}, {"system.pricing_providers", "Provider spend"},
                  {"system.pricing_vaults", "Vault spend"}}},
        {kCostAlerts, {{"system.pricing_alerts", "Budget alerts"}, {"system.pricing_catalog", "The price catalog"}}},
        {kOverrides, {{"system.pricing_overrides", "Budget overrides"}}},
        {"/health/activity#trends", {{"system.trends", "Trends"}}},
    };
    for (const auto& [href, cards] : unavailable)
        for (const auto& [card, title] : cards)
            all.push_back(cls(std::string(card) + ".unavailable", card, std::string(title) + " could not be checked", "warning",
                              false, {open("Open health", href)}));
    return all;
}

}

const std::vector<FindingClass>& catalog() {
    static const std::vector<FindingClass> all = build();
    return all;
}

const FindingClass* findClass(const std::string_view code) {
    const auto& all = catalog();
    const auto it = std::ranges::find(all, code, &FindingClass::code);
    return it == all.end() ? nullptr : &*it;
}

void to_json(nlohmann::json& j, const Remedy& remedy) {
    j = nlohmann::json{
        {"id", remedy.id},
        {"label", remedy.label},
        {"kind", remedy.kind},
        {"href", remedy.href ? nlohmann::json(*remedy.href) : nlohmann::json(nullptr)},
        {"command", remedy.command ? nlohmann::json(*remedy.command) : nlohmann::json(nullptr)},
        {"payload", remedy.payload},
        {"effect", remedy.effect ? nlohmann::json(*remedy.effect) : nlohmann::json(nullptr)},
    };
}

void to_json(nlohmann::json& j, const FindingClass& cls) {
    j = nlohmann::json{
        {"class", cls.code},
        {"card_id", cls.cardId},
        {"title", cls.title},
        {"max_severity", cls.maxSeverity},
        {"notifies", cls.notifies},
        {"remedies", cls.remedies},
    };
}

}
