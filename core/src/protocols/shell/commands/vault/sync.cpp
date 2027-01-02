#include "json/Bounded.hpp"
#include "protocols/shell/commands/vault.hpp"
#include "ops/Hybrid.hpp"
#include "ops/BucketRule.hpp"
#include "ops/CloudStorage.hpp"
#include "ops/Stats.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "runtime/Deps.hpp"
#include "sync/Controller.hpp"
#include "sync/Cloud.hpp"
#include "sync/Planner.hpp"
#include "storage/Engine.hpp"
#include "rbac/identities/User.hpp"
#include "units/Size.hpp"
#include "vault/model/Vault.hpp"
#include "sync/model/LocalPolicy.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "sync/model/Policy.hpp"
#include "db/encoding/interval.hpp"
#include "db/query/vault/Vault.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/sync/Policy.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "log/Registry.hpp"
#include "db/query/sync/ManifestApply.hpp"
#include "db/encoding/timestamp.hpp"
#include "CommandUsage.hpp"
#include "diag/Failure.hpp"
#include "protocols/shell/Table.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/ScopedS3RequestBudget.hpp"
#include "storage/s3/pricing/PriceBudget.hpp"
#include "storage/s3/pricing/PriceEstimate.hpp"
#include "fs/model/File.hpp"
#include "sync/model/Event.hpp"
#include "sync/model/RemoteManifest.hpp"
#include "ops/Upstream.hpp"
#include "sync/events/Applier.hpp"
#include "sync/events/Event.hpp"
#include "sync/events/Ingest.hpp"
#include "storage/s3/provider/admin/Admin.hpp"
#include "vault/model/S3Vault.hpp"
#include "vault/model/APIKey.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <fmt/format.h>
#include <fstream>
#include <nlohmann/json.hpp>
#include <vl/keykit/uid.hpp>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>
#include <memory>

using namespace vh;
using namespace vh::protocols::shell;
using namespace vh::protocols::shell::commands::vault;
using namespace vh::vault::model;
using namespace vh::storage;
using namespace vh::sync::model;
using namespace vh::db::encoding;

namespace {
    constexpr std::array<std::string_view, 20> DEFAULT_S3_INVENTORY_SCHEMA = {
        "bucket",
        "key",
        "version_id",
        "is_latest",
        "is_delete_marker",
        "size",
        "last_modified_date",
        "etag",
        "storage_class",
        "is_multipart_uploaded",
        "replication_status",
        "encryption_status",
        "object_lock_retain_until_date",
        "object_lock_retention_mode",
        "object_lock_legal_hold_status",
        "intelligent_tiering_access_tier",
        "bucket_key_status",
        "checksum_algorithm",
        "object_access_control_list",
        "object_owner"
    };

    std::string trim(std::string value) {
        while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front()))) value.erase(value.begin());
        while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back()))) value.pop_back();
        return value;
    }

    std::string stripQuotes(std::string value) {
        value = trim(std::move(value));
        if (value.size() >= 2 && value.front() == '"' && value.back() == '"')
            return value.substr(1, value.size() - 2);
        return value;
    }

    std::string canonicalColumn(std::string value) {
        value = trim(std::move(value));
        std::string out;
        out.reserve(value.size());
        for (const auto c : value) {
            if (std::isalnum(static_cast<unsigned char>(c)))
                out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        return out;
    }

    bool truthy(std::string value) {
        value = canonicalColumn(std::move(value));
        return value == "true" || value == "1" || value == "yes";
    }

    std::vector<std::string> parseCsvRow(const std::string& line) {
        std::vector<std::string> fields;
        std::string current;
        bool quoted = false;

        for (size_t i = 0; i < line.size(); ++i) {
            const char c = line[i];
            if (c == '"') {
                if (quoted && i + 1 < line.size() && line[i + 1] == '"') {
                    current.push_back('"');
                    ++i;
                } else quoted = !quoted;
            } else if (c == ',' && !quoted) {
                fields.push_back(trim(std::move(current)));
                current.clear();
            } else current.push_back(c);
        }

        fields.push_back(trim(std::move(current)));
        return fields;
    }

    std::vector<std::string> parseSchema(const std::string& schema) {
        std::vector<std::string> columns;
        std::string token;
        std::istringstream input(schema);
        while (std::getline(input, token, ',')) columns.push_back(canonicalColumn(token));
        return columns;
    }

    std::vector<std::string> defaultInventorySchema() {
        std::vector<std::string> schema;
        schema.reserve(DEFAULT_S3_INVENTORY_SCHEMA.size());
        for (const auto column : DEFAULT_S3_INVENTORY_SCHEMA)
            schema.emplace_back(canonicalColumn(std::string(column)));
        return schema;
    }

    std::optional<size_t> findColumn(
        const std::vector<std::string>& columns,
        const std::initializer_list<std::string_view> aliases) {
        for (const auto alias : aliases) {
            const auto canonical = canonicalColumn(std::string(alias));
            const auto it = std::ranges::find(columns, canonical);
            if (it != columns.end()) return static_cast<size_t>(std::distance(columns.begin(), it));
        }
        return std::nullopt;
    }

    std::string fieldAt(const std::vector<std::string>& row, const std::optional<size_t> index) {
        if (!index || *index >= row.size()) return {};
        return stripQuotes(row[*index]);
    }

    std::optional<uint64_t> parseUint64(const std::string& value) {
        const auto trimmed = trim(value);
        if (trimmed.empty()) return std::nullopt;
        uint64_t parsed = 0;
        for (const auto c : trimmed) {
            if (!std::isdigit(static_cast<unsigned char>(c))) return std::nullopt;
            parsed = (parsed * 10) + static_cast<uint64_t>(c - '0');
        }
        return parsed;
    }

    std::optional<std::time_t> parseObjectTime(const std::string& value) {
        if (trim(value).empty()) return std::nullopt;
        try {
            return parsePostgresTimestamp(value);
        } catch (...) {
            return std::nullopt;
        }
    }

    std::vector<std::shared_ptr<vh::fs::model::File>> parseInventoryCsv(
        const std::filesystem::path& filePath,
        const std::optional<std::string>& schemaOpt,
        const bool forceHeader,
        size_t& skippedRows) {
        std::ifstream input(filePath);
        if (!input) throw std::runtime_error("unable to open inventory CSV: " + filePath.string());

        std::vector<std::string> columns;
        std::vector<std::shared_ptr<vh::fs::model::File>> files;
        bool columnsReady = false;

        if (schemaOpt) {
            columns = parseSchema(*schemaOpt);
            columnsReady = true;
        }

        const auto keyIdxFor = [&]() { return findColumn(columns, {"key", "object_key", "objectkey"}); };
        const auto sizeIdxFor = [&]() { return findColumn(columns, {"size", "size_bytes", "sizebytes"}); };

        std::string line;
        while (std::getline(input, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (trim(line).empty()) continue;

            auto row = parseCsvRow(line);
            if (!columnsReady) {
                auto header = row;
                for (auto& column : header) column = canonicalColumn(column);
                const bool looksLikeHeader =
                    findColumn(header, {"key", "object_key", "objectkey"}) &&
                    findColumn(header, {"size", "size_bytes", "sizebytes"});

                if (forceHeader || looksLikeHeader) {
                    columns = std::move(header);
                    columnsReady = true;
                    continue;
                }

                columns = defaultInventorySchema();
                columnsReady = true;
            }

            const auto keyIdx = keyIdxFor();
            const auto sizeIdx = sizeIdxFor();
            if (!keyIdx || !sizeIdx) throw std::runtime_error("inventory schema must include key and size columns");

            const auto deleteMarker = fieldAt(row, findColumn(columns, {"is_delete_marker", "isdeletemarker"}));
            if (truthy(deleteMarker)) {
                ++skippedRows;
                continue;
            }

            const auto key = fieldAt(row, keyIdx);
            const auto size = parseUint64(fieldAt(row, sizeIdx));
            if (key.empty() || !size || remote_manifest::isVaulthallaManifestKey(key)) {
                ++skippedRows;
                continue;
            }

            auto file = std::make_shared<vh::fs::model::File>(
                key,
                *size,
                parseObjectTime(fieldAt(row, findColumn(columns, {
                    "last_modified_date",
                    "lastmodifieddate",
                    "last_modified",
                    "lastmodified"
                }))));

            if (auto etag = fieldAt(row, findColumn(columns, {"etag", "e_tag"})); !etag.empty())
                file->remote_etag = etag;
            if (auto version = fieldAt(row, findColumn(columns, {"version_id", "versionid"})); !version.empty())
                file->remote_version_id = version;

            if (auto storageClass = fieldAt(row, findColumn(columns, {"storage_class", "storageclass"}));
                !storageClass.empty())
                file->remote_storage_class = storageClass;

            if (auto tier = fieldAt(row, findColumn(columns, {
                    "intelligent_tiering_access_tier",
                    "intelligenttieringaccesstier"
                }));
                !tier.empty()) {
                if (!file->remote_storage_class) file->remote_storage_class = "INTELLIGENT_TIERING";
                const auto canonicalTier = canonicalColumn(tier);
                if (canonicalTier != "frequentaccess" && canonicalTier != "frequent")
                    file->remote_restore_status = "IntelligentTieringAccessTier=" + tier;
            }

            files.push_back(std::move(file));
        }

        return files;
    }

    void collectS3EventRecords(const nlohmann::json& payload, std::vector<nlohmann::json>& records) {
        if (!payload.is_object()) return;

        if (payload.contains("Records") && payload.at("Records").is_array()) {
            for (const auto& record : payload.at("Records")) {
                if (record.contains("s3")) records.push_back(record);
                else if (record.contains("body") && record.at("body").is_string()) {
                    try {
                        collectS3EventRecords(vh::bounded_json::parse(record.at("body").get<std::string>()), records);
                    } catch (...) {}
                } else if (record.contains("Sns") && record.at("Sns").contains("Message") &&
                           record.at("Sns").at("Message").is_string()) {
                    try {
                        const auto message = record.at("Sns").at("Message").get<std::string>();
                        collectS3EventRecords(vh::bounded_json::parse(message), records);
                    } catch (...) {}
                }
            }
            return;
        }

        if (payload.contains("s3")) records.push_back(payload);
    }

    // S3 event notification records from a file (a notification, an SQS dump, an SNS envelope), one JSON text each,
    // for ops::upstream::ingestEventRecords (the same durable inbox and applier as queue deliveries, #96).
    std::vector<std::string> readS3EventRecords(const std::filesystem::path& filePath) {
        std::ifstream input(filePath);
        if (!input) throw std::runtime_error("unable to open S3 event JSON: " + filePath.string());
        const auto payload = vh::bounded_json::parse(input);
        std::vector<nlohmann::json> records;
        collectS3EventRecords(payload, records);
        std::vector<std::string> out;
        out.reserve(records.size());
        for (const auto& r : records) out.push_back(r.dump());
        return out;
    }

    // The vault's pass lease for a command that rewrites the remote index (a reconcile LIST, an inventory import), so
    // it never interleaves with an event batch or a sync pass (#96).
    struct IndexLease {
        unsigned int vaultId;
        bool held = false;
        explicit IndexLease(const unsigned int id) : vaultId(id) {
            const auto& controller = runtime::Deps::get().syncController;
            held = !controller || controller->tryAcquirePass(vaultId);
        }
        ~IndexLease() {
            if (!held) return;
            if (const auto& controller = runtime::Deps::get().syncController) controller->releasePass(vaultId);
        }
        IndexLease(const IndexLease&) = delete;
        IndexLease& operator=(const IndexLease&) = delete;
    };

    std::string remoteIndexSummaryString(
        const db::query::sync::RemoteIndexSummary& summary,
        const std::optional<std::chrono::seconds>& maxAge) {
        const auto optionalTime = [](const std::optional<std::time_t>& value) {
            return value ? timestampToString(*value) : std::string("unknown");
        };

        std::ostringstream out;
        out << "\n  Remote Index:\n"
            << "    Source: " << summary.source.value_or(summary.object_count > 0 ? "mixed" : "none") << "\n"
            << "    Indexed At: " << optionalTime(summary.indexed_at) << "\n"
            << "    Object Count: " << summary.object_count << "\n"
            << "    Freshness: " << (summary.isStale(maxAge) ? "stale" : "fresh") << "\n"
            << "    Manifest ETag: " << summary.manifest_etag.value_or("unknown") << "\n"
            << "    Manifest Generated At: " << optionalTime(summary.manifest_generated_at) << "\n"
            << "    Manifest Object Count: "
            << (summary.manifest_object_count ? std::to_string(*summary.manifest_object_count) : std::string("unknown"));
        return out.str();
    }

    std::string s3CostEstimateString(const S3CostEstimate& estimate) {
        std::ostringstream out;
        out << "  Estimated S3 requests:\n"
            << "    LIST: " << estimate.list_requests << "\n"
            << "    HEAD: " << estimate.head_requests << "\n"
            << "    GET: " << estimate.get_requests << "\n"
            << "    PUT: " << estimate.put_requests << "\n"
            << "    COPY: " << estimate.copy_requests << "\n"
            << "    DELETE: " << estimate.delete_requests << "\n"
            << "  Estimated traffic:\n"
            << "    Body download bytes: " << estimate.planned_body_download_bytes << "\n"
            << "    Upload bytes: " << estimate.planned_upload_bytes << "\n"
            << "    Cache/index-only objects: " << estimate.remote_index_objects << "\n"
            << "    Archive-tier body downloads skipped: " << estimate.archive_tier_downloads_skipped;
        return out.str();
    }

    uint64_t countPlanActions(const std::vector<Action>& plan, const ActionType type) {
        return static_cast<uint64_t>(std::ranges::count_if(plan, [type](const auto& action) {
            return action.type == type;
        }));
    }

    bool hasUsableLocalRemoteIndex(const db::query::sync::RemoteIndexSummary& summary) {
        return summary.indexed_at.has_value() ||
               summary.manifest_updated_at.has_value() ||
               summary.manifest_object_count.has_value();
    }
}

static CommandResult handle_vault_sync(const CommandCall& call) {
    const auto usage = resolveUsage({"vault", "sync"});
    validatePositionals(call, usage);

    const auto vLkp = resolveVault(call, call.positionals[0], usage, "vault sync");
    if (!vLkp || !vLkp.ptr) return invalid(vLkp.error);
    const auto vault = vLkp.ptr;
    const auto label = "'" + vault->name + "' (ID: " + std::to_string(vault->id) + ")";

    return runOp("vault sync", [&] { return ops::vaults::triggerSync(call.user, vault->id, remoteFromOption(call)); },
        [&](const auto started) {
            if (started == ops::vaults::SyncStart::Started) return "Vault sync initiated for " + label;
            return "Vault sync already running for " + label + "; queued an immediate rerun after it finishes";
        });
}

// The bucket a command that changes or replaces what is known of one works with (vault::remotes::resolve). Throws
// ops::Error, also for a paused one: it gets no request.
static const Remote& remoteToWork(const CommandCall& call, const CloudEngine& cloud) {
    const auto which = remoteFromOption(call);
    const auto& remote = vh::vault::remotes::resolve(cloud, which);
    if (!remote.syncs())
        throw vh::ops::Conflict(fmt::format("remote {} is {}: it gets no request", remote.row().name,
                                            vh::vault::model::to_string(remote.state())));
    return remote;
}

// " of remote b2" when the vault has several.
static std::string ofRemote(const CloudEngine& cloud, const Remote& remote) {
    return cloud.remotes().size() > 1 ? " of remote " + remote.row().name : std::string{};
}

static CommandResult handle_vault_sync_update(const CommandCall& call) {
    const auto usage = resolveUsage({"vault", "sync", "update"});
    validatePositionals(call, usage);

    const auto vLkp = resolveVault(call, call.positionals[0], usage, "vault sync update");
    if (!vLkp || !vLkp.ptr) return invalid(vLkp.error);
    const auto vault = vLkp.ptr;

    return runOp("vault sync update", [&] { return ops::vaults::updateSync(call.user, vault->id, syncPatchFromOptions(call)); },
        [&](const auto& policy) -> std::string {
            if (const auto remote = std::dynamic_pointer_cast<RemotePolicy>(policy))
                return "Successfully updated S3 vault sync configuration!\n" + to_string(remote);
            return "Successfully updated local vault sync configuration!\n" +
                   to_string(std::static_pointer_cast<LocalPolicy>(policy));
        });
}

static CommandResult handle_vault_sync_reconcile(const CommandCall& call) {
    constexpr const auto* ERR = "vault sync reconcile";

    const auto usage = resolveUsage({"vault", "sync", "reconcile"});
    validatePositionals(call, usage);

    const auto eLkp = resolveEngine(call, call.positionals[0], usage, ERR);
    if (!eLkp || !eLkp.ptr) return invalid(eLkp.error);
    const auto engine = eLkp.ptr;

    using Perm = rbac::permission::vault::sync::SyncActionPermissions;
    if (!rbac::resolver::Vault::has<Perm>({
        .user = call.user,
        .permission = Perm::Trigger,
        .vault_id = engine->vault->id
    })) return invalid("vault sync reconcile: you do not have permission to reconcile this vault");

    if (engine->vault->type != VaultType::S3)
        return invalid("vault sync reconcile: remote reconciliation is only available for S3 vaults");

    const auto cloud = std::static_pointer_cast<CloudEngine>(engine);
    const Remote* bucket = nullptr;
    try {
        bucket = &remoteToWork(call, *cloud);
    } catch (const ops::Error& e) {
        return invalid("vault sync reconcile: " + std::string(e.what()));
    }
    const auto& remote = *bucket;
    const auto policy = cloud->remote_policy();
    const auto priorIndexedObjects = db::query::sync::RemoteObjectIndex::count(remote.ref());
    const auto estimatedListRequests = priorIndexedObjects > 0 ? ((priorIndexedObjects + 999) / 1000) : uint64_t{0};

    if (!policy->s3_request_budget.max_list_requests &&
        !hasFlag(call, std::vector<std::string>{"allow-list-scan"})) {
        return invalid(
            "vault sync reconcile: full bucket LIST scans require --allow-list-scan or a configured --s3-budget-list.\n"
            "  Pre-run LIST estimate: " + (
                priorIndexedObjects > 0
                    ? std::to_string(estimatedListRequests) + " based on " + std::to_string(priorIndexedObjects) + " indexed objects"
                    : std::string("unknown; no prior remote index was available")));
    }

    const IndexLease lease(engine->vault->id);
    if (!lease.held)
        return invalid("vault sync reconcile: a sync pass or event batch of this vault is running; try again shortly");

    try {
        const ScopedS3RequestBudget s3Budget(remote, policy->s3_request_budget);

        if (db::query::sync::BucketRule::bucket(remote.ref()).stopped_at)
            return invalid("vault sync reconcile: syncing with this bucket stopped, as it isn't the one the vault knew. See "
                           "vh vault sync bucket " + std::to_string(engine->vault->id));
        const auto listStartedAt = std::time(nullptr);
        const auto remoteMap = remote.getGroupedFilesFromS3();
        std::vector<std::shared_ptr<vh::fs::model::File>> files;
        files.reserve(remoteMap.size());
        for (const auto& [_, file] : remoteMap) files.push_back(file);
        db::query::sync::RemoteObjectIndex::replaceFromListObjects(remote.ref(), files);
        db::query::sync::BucketRule::listed(remote.ref());
        remote.publishRemoteIndexManifestWithRetry();
        // A full listing: the event subscription's new baseline (older events are superseded by it).
        try {
            vh::sync::events::Applier::onBaselineListed(engine->vault->id, listStartedAt);
        } catch (const std::exception&) {}

        const auto metrics = s3Budget.metrics();

        return ok(
            "Remote index" + ofRemote(*cloud, remote) + " reconciled for '" + engine->vault->name + "' (ID: " + std::to_string(engine->vault->id) + ")\n"
            "  Pre-run LIST estimate: " + (
                priorIndexedObjects > 0
                    ? std::to_string(estimatedListRequests) + " based on " + std::to_string(priorIndexedObjects) + " indexed objects"
                    : std::string("unknown; no prior remote index was available")) + "\n"
            "  Objects indexed: " + std::to_string(files.size()) + "\n"
            "  LIST requests: " + std::to_string(metrics.list_requests) + " (S3 returns up to 1,000 objects per request)\n"
            "  HEAD requests: " + std::to_string(metrics.head_requests) + "\n"
            "  GET requests: " + std::to_string(metrics.get_requests) + "\n"
            "  PUT requests: " + std::to_string(metrics.put_requests) + "\n"
            "  COPY requests: " + std::to_string(metrics.copy_requests) + "\n"
            "  DELETE requests: " + std::to_string(metrics.delete_requests) + "\n"
            "  Downloaded: " + units::sizeText(metrics.downloaded_bytes));
    } catch (const std::exception& e) {
        return invalid("vault sync reconcile: " + std::string(e.what()));
    }
}

static CommandResult handle_vault_sync_inventory(const CommandCall& call) {
    constexpr const auto* ERR = "vault sync inventory";

    const auto usage = resolveUsage({"vault", "sync", "inventory"});
    validatePositionals(call, usage);

    const auto eLkp = resolveEngine(call, call.positionals[0], usage, ERR);
    if (!eLkp || !eLkp.ptr) return invalid(eLkp.error);
    const auto engine = eLkp.ptr;

    using Perm = rbac::permission::vault::sync::SyncActionPermissions;
    if (!rbac::resolver::Vault::has<Perm>({
        .user = call.user,
        .permission = Perm::Trigger,
        .vault_id = engine->vault->id
    })) return invalid("vault sync inventory: you do not have permission to import inventory for this vault");

    if (engine->vault->type != VaultType::S3)
        return invalid("vault sync inventory: inventory import is only available for S3 vaults");

    const auto fileOpt = optVal(call, usage->resolveRequired("file")->option_tokens);
    if (!fileOpt || fileOpt->empty()) return invalid("vault sync inventory: --file is required");

    const auto inventoryPath = std::filesystem::path(*fileOpt);
    if (!std::filesystem::exists(inventoryPath))
        return invalid("vault sync inventory: file does not exist: " + inventoryPath.string());

    const auto cloud = std::static_pointer_cast<CloudEngine>(engine);
    const Remote* bucket = nullptr;
    try {
        bucket = &remoteToWork(call, *cloud);
    } catch (const ops::Error& e) {
        return invalid("vault sync inventory: " + std::string(e.what()));
    }
    const auto& remote = *bucket;
    const auto policy = cloud->remote_policy();

    const IndexLease lease(engine->vault->id);
    if (!lease.held)
        return invalid("vault sync inventory: a sync pass or event batch of this vault is running; try again shortly");

    try {
        size_t skippedRows = 0;
        const auto schemaOpt = optVal(call, usage->resolveOptional("schema")->option_tokens);
        const auto files = parseInventoryCsv(
            inventoryPath,
            schemaOpt,
            hasFlag(call, std::vector<std::string>{"has-header", "header"}),
            skippedRows);

        db::query::sync::RemoteObjectIndex::replace(remote.ref(), files, "inventory");

        const ScopedS3RequestBudget s3Budget(remote, policy->s3_request_budget);
        remote.publishRemoteIndexManifestWithRetry();
        const auto metrics = s3Budget.metrics();

        return ok(
            "S3 inventory" + ofRemote(*cloud, remote) + " imported for '" + engine->vault->name + "' (ID: " + std::to_string(engine->vault->id) + ")\n"
            "  Objects indexed: " + std::to_string(files.size()) + "\n"
            "  Rows skipped: " + std::to_string(skippedRows) + "\n"
            "  Manifest PUT requests: " + std::to_string(metrics.put_requests) + "\n"
            "  Manifest HEAD requests: " + std::to_string(metrics.head_requests));
    } catch (const std::exception& e) {
        return invalid("vault sync inventory: " + std::string(e.what()));
    }
}

static CommandResult handle_vault_sync_events(const CommandCall& call) {
    constexpr const auto* ERR = "vault sync events";

    const auto usage = resolveUsage({"vault", "sync", "events"});
    validatePositionals(call, usage);

    const auto eLkp = resolveEngine(call, call.positionals[0], usage, ERR);
    if (!eLkp || !eLkp.ptr) return invalid(eLkp.error);
    const auto engine = eLkp.ptr;

    using Perm = rbac::permission::vault::sync::SyncActionPermissions;
    if (!rbac::resolver::Vault::has<Perm>({
        .user = call.user,
        .permission = Perm::Trigger,
        .vault_id = engine->vault->id
    })) return invalid("vault sync events: you do not have permission to ingest event notifications for this vault");

    if (engine->vault->type != VaultType::S3)
        return invalid("vault sync events: S3 event ingestion is only available for S3 vaults");

    const auto fileOpt = optVal(call, usage->resolveRequired("file")->option_tokens);
    if (!fileOpt || fileOpt->empty()) return invalid("vault sync events: --file is required");

    const auto eventPath = std::filesystem::path(*fileOpt);
    if (!std::filesystem::exists(eventPath))
        return invalid("vault sync events: file does not exist: " + eventPath.string());

    try {
        const auto records = readS3EventRecords(eventPath);
        if (records.empty()) return invalid("vault sync events: no S3 event records found");
        const auto r = ops::upstream::ingestEventRecords(call.user, engine->vault->id, records);

        std::string pass = r.pass_started ? "started" : r.busy ? "queued (another pass is running)" : r.held
            ? "held until the baseline listing completes" : "not needed";
        return ok(
            "S3 event notifications ingested for '" + engine->vault->name + "' (ID: " + std::to_string(engine->vault->id) + ")\n"
            "  Records read: " + std::to_string(r.records) + "\n"
            "  Events stored: " + std::to_string(r.inserted) + " new, " +
                std::to_string(r.events - r.inserted) + " already known\n"
            "  Records skipped: " + std::to_string(r.skipped) + "\n"
            "  Applied to the remote index: " + std::to_string(r.applied) + "\n"
            "  Vaulthalla's own writes: " + std::to_string(r.self) + "\n"
            "  Superseded or unchanged: " + std::to_string(r.superseded) + "\n"
            "  Scoped sync pass: " + pass);
    } catch (const ops::Error& e) {
        return invalid("vault sync events: " + std::string(e.what()));
    } catch (const std::exception& e) {
        return invalid("vault sync events: " + std::string(e.what()));
    }
}

// The encrypted manifest of an opaque_v1 vault (db::query::sync::ManifestApply::status): the recorded root, the
// writers, an apply in progress, entries waiting for a file to close, and the last apply of another writer's root.
static std::string manifestStatusString(const std::shared_ptr<vh::storage::Engine>& engine,
                                        const vh::vault::model::RemoteRef remote) {
    const auto s3 = std::dynamic_pointer_cast<vh::vault::model::S3Vault>(engine->vault);
    if (!s3 || s3->storage_layout != vh::vault::model::StorageLayout::OpaqueV1) return {};
    const auto st = engine->vault->uid
                        ? vh::ops::cloud_storage::describeReplicas(vl::keykit::toBase32(*engine->vault->uid),
                                                                   db::query::sync::ManifestApply::status(remote))
                        : db::query::sync::ManifestApply::status(remote);
    const auto num = [](const nlohmann::json& v) { return v.is_null() ? std::string("none") : std::to_string(v.get<uint64_t>()); };
    std::ostringstream out;
    out << "\nManifest:\n  root epoch: " << num(st["epoch"]) << " (last own: " << num(st["own_epoch"]) << ")\n";
    if (!st["applying_epoch"].is_null()) out << "  applying: epoch " << num(st["applying_epoch"]) << " (incomplete)\n";
    if (const auto& a = st["ahead"]; !a.is_null())
        out << "  the bucket is newer than this server: "
            << (a["epoch"].is_null() ? std::string("sealed with a key this server doesn't have")
                                     : "epoch " + std::to_string(a["epoch"].get<uint64_t>()))
            << (a["published_at"].is_null() ? "" : " of " + a["published_at"].get<std::string>())
            << (a["moved"].get<bool>() ? ", and another server keeps writing to it under this server's name" : "") << "\n"
            << (a["accepted"].get<bool>() ? "    it is taken in by the next sync\n"
                                          : "    nothing is written there until you decide: vh vault remote catch-up " +
                                                std::to_string(remote.vault_id) + "\n");
    if (st["writers"].size() > 1) {
        // A replicated vault (experimental): each writer and its last root this server recorded.
        out << "  writers: " << st["writers"].size() << (st["behind"].get<bool>() ? " (this server is behind)" : "")
            << "\n";
        for (const auto& r : st["replicas"])
            out << "    " << r["node_id"].get<std::string>() << (r["self"].get<bool>() ? " (this server)" : "")
                << ": last root " << (r["last_epoch"].is_null() ? std::string("none seen here")
                                                                 : "epoch " + std::to_string(r["last_epoch"].get<uint64_t>()))
                << (r["last_published_at"].is_null() ? "" : " at " + r["last_published_at"].get<std::string>())
                << (r["cloud"].is_null() || r["cloud"] == "listed"
                        ? std::string()
                        : r["cloud"] == "former" ? "; Vaulthalla Cloud removed it (the next publish drops it)"
                        : r["cloud"] == "unlisted" ? "; reported removed to Vaulthalla Cloud, which still lists it"
                                                   : "; Vaulthalla Cloud doesn't list it")
                << "\n";
    }
    for (const auto& c : st["cloud_only"])
        out << "  Vaulthalla Cloud also lists " << c["name"].get<std::string>() << " (" << c["node_id"].get<std::string>()
            << "), which isn't a writer here"
            << (c["unlisted_by"].is_null() ? " (joining, or removed by a writer: the account holder removes it in the portal)"
                                           : "; " + c["unlisted_by"].get<std::string>() +
                                                 " removed it: the account holder removes it in the portal")
            << "\n";
    if (const auto& c = st["writers_change"]; !c.is_null())
        out << "  writers change not published yet: " << c["kind"].get<std::string>() << " "
            << c["node"].get<std::string>() << "\n";
    if (st["deferred"].get<int64_t>() > 0) out << "  deferred until closed: " << st["deferred"].get<int64_t>() << "\n";
    if (const auto& a = st["last_apply"]; !a.is_null()) {
        out << "  last apply: epoch " << a["epoch"].get<uint64_t>() << " from node " << a["producer"].get<std::string>()
            << " at " << a["at"].get<std::string>() << (a["recorded"].get<bool>() ? "" : " (not recorded)") << "\n"
            << "    applied " << a["applied"] << ", skipped " << a["skipped"] << ", deferred " << a["deferred"]
            << ", kept " << a["kept"] << "; conflicts decided " << a["conflicts_decided"] << ", open "
            << a["conflicts_open"] << (a["union_base"].get<bool>() ? "; merged without a base copy" : "") << "\n";
        if (!a["stopped"].is_null()) out << "    stopped: " << a["stopped"].get<std::string>() << "\n";
        for (const auto& n : a["notes"]) out << "    note: " << n.get<std::string>() << "\n";
    }
    return out.str();
}

static CommandResult handle_vault_sync_info(const CommandCall& call) {
    constexpr const auto* ERR = "vault sync info";

    const auto usage = resolveUsage({"vault", "sync", "info"});
    validatePositionals(call, usage);

    const auto eLkp = resolveEngine(call, call.positionals[0], usage, ERR);
    if (!eLkp || !eLkp.ptr) return invalid(eLkp.error);
    const auto engine = eLkp.ptr;

    using Perm = rbac::permission::vault::sync::SyncConfigPermissions;
    if (!rbac::resolver::Vault::has<Perm>({
        .user = call.user,
        .permission = Perm::View,
        .vault_id = engine->vault->id
    })) return invalid("vault sync info: you do not have permission to view the sync configuration for this vault");

    if (!engine->sync) return invalid("vault sync info: vault does not have a sync configuration");

    // The stored policy, with the last sync and last success the passes record in the sync table. The engine's
    // copy was loaded with the vault and printed 1970-01-01 for both until the next restart.
    auto policy = engine->sync;
    try {
        if (auto stored = db::query::sync::Policy::getSync(engine->vault->id)) policy = std::move(stored);
    } catch (const std::exception& e) {
        log::Registry::shell()->warn("[vault sync info] vault {}: stored sync policy unreadable, showing the loaded one: {}",
                                     engine->vault->id, e.what());
    }

    if (engine->vault->type == VaultType::S3) {
        const auto rsync = std::static_pointer_cast<RemotePolicy>(policy);
        const auto cloud = std::static_pointer_cast<CloudEngine>(engine);
        auto out = to_string(rsync);
        for (const auto& remote : cloud->remotes()) {
            if (cloud->remotes().size() > 1)
                out += fmt::format("\n\nRemote {} (bucket {}, {}):", remote->row().name, remote->row().bucket,
                                   vh::vault::model::to_string(remote->state()));
            out += remoteIndexSummaryString(db::query::sync::RemoteObjectIndex::summary(remote->ref()),
                                            rsync->max_remote_index_age) +
                   manifestStatusString(engine, remote->ref());
        }
        return ok(out);
    }

    return ok(to_string(policy));
}

// What the next pass of one bucket would do. Throws why it can't be told.
static std::string dryRunText(const std::shared_ptr<CloudEngine>& cloud, const Remote& remote, const bool refreshIndex,
                              const bool refreshPricing, const bool noPricing) {
    const auto policy = cloud->remote_policy();
    if (refreshIndex && !remote.syncs())
        throw std::runtime_error(fmt::format("remote {} is {}: it gets no request; leave out --refresh-index",
                                             remote.row().name, vh::vault::model::to_string(remote.state())));
    const ScopedS3RequestBudget s3Budget(remote, policy->s3_request_budget);
    const bool manifestRefreshed = refreshIndex
        ? remote.refreshRemoteIndexFromManifestIfChanged()
        : false;
    const auto summary = db::query::sync::RemoteObjectIndex::summary(remote.ref());

    // A bucket that is still filling is planned from nothing before its first listing.
    if (!hasUsableLocalRemoteIndex(summary) && remote.state() != RemoteState::Filling)
        throw std::runtime_error("no remote index is available; run reconcile, inventory import, event ingestion, or dry-run --refresh-index.");

    if (!manifestRefreshed && summary.isStale(policy->max_remote_index_age))
        throw std::runtime_error("remote index is stale; run dry-run --refresh-index, reconcile, inventory import, or event ingestion.");

    auto ctx = std::make_shared<sync::Cloud>(cloud, remote);
    ctx->event = std::make_shared<Event>();
    ctx->event->vault_id = cloud->vault->id;
    ctx->initPreviewBins();

    S3CostEstimate planningNotes;
    const auto plan = vh::sync::Planner::build(ctx, policy, &planningNotes);
    auto estimate = vh::sync::Planner::estimateS3Cost(plan, cloud->opaqueLayout(), cloud.get());
    estimate.archive_tier_downloads_skipped = planningNotes.archive_tier_downloads_skipped;
    const auto priceEstimate = vh::storage::s3::pricing::estimatePlannedS3Sync(
        remote,
        estimate,
        {.force_refresh = refreshPricing, .disabled = noPricing});
    const auto budgetPriceEstimate = vh::storage::s3::pricing::estimatePlannedS3Sync(
        remote,
        estimate,
        {
            .force_refresh = refreshPricing,
            .disabled = noPricing,
            .mode = vh::storage::s3::pricing::PriceEstimateMode::BudgetConservative
        });
    const auto profile = remote.providerProfile();
    const auto costProfileId = profile ? profile->costProfileId() : std::optional<std::string>{};
    const auto providerKey = costProfileId
        ? *costProfileId
        : (profile ? profile->id() : std::string{"unknown"});
    const bool providerSupported = costProfileId &&
        vh::storage::s3::pricing::isSupportedPriceBudgetProvider(*costProfileId);
    const vh::storage::s3::pricing::PriceBudgetService priceBudgetService;
    const auto priceBudgetDecision = priceBudgetService.preflight({
        .vault_id = cloud->vault->id,
        .run_uuid = ctx->event->run_uuid,
        .provider_key = providerKey,
        .provider_supported = providerSupported,
        .estimate = budgetPriceEstimate,
        .dry_run = true,
        .override_policy_ids = {},
        .gateway_credential_id = {},
        .request_uuid = {},
        .operation = {},
        .object_key = {},
        .gateway_scopes_only = false,
        .synthetic = false,
        .usage_source = {}
    });

    const auto metrics = s3Budget.metrics();
    std::ostringstream out;
    out << "S3 sync dry-run" << ofRemote(*cloud, remote) << " for '" << cloud->vault->name << "' (ID: " << cloud->vault->id
        << ")\n";
    if (refreshIndex)
        out << "  Note: --refresh-index may refresh the remote index manifest before planning.\n";
    if (refreshPricing)
        out << "  Note: --refresh-pricing asked for a price catalog fetch in the background; these figures use the "
               "catalog already cached.\n";
    out << "  Plan actions:\n"
        << "    Upload: " << countPlanActions(plan, ActionType::Upload) << "\n"
        << "    Download: " << countPlanActions(plan, ActionType::Download) << "\n"
        << "    Index remote-only: " << countPlanActions(plan, ActionType::IndexRemoteOnly) << "\n"
        << "    Delete remote: " << countPlanActions(plan, ActionType::DeleteRemote) << "\n"
        << "    Delete local: " << countPlanActions(plan, ActionType::DeleteLocal) << "\n"
        << s3CostEstimateString(estimate) << "\n"
        << "  Planning S3 requests used:\n"
        << "    HEAD: " << metrics.head_requests << "\n"
        << "    GET: " << metrics.get_requests << "\n"
        << "    LIST: " << metrics.list_requests << "\n"
        << vh::storage::s3::pricing::formatPriceEstimateForDryRun(
            priceEstimate,
            "Reporting estimate") << "\n"
        << vh::storage::s3::pricing::formatPriceEstimateForDryRun(
            budgetPriceEstimate,
            "Budget-safe estimate") << "\n"
        << vh::storage::s3::pricing::formatPriceBudgetDecisionForDryRun(priceBudgetDecision) << "\n"
        << remoteIndexSummaryString(summary, policy->max_remote_index_age);

    return out.str();
}

static CommandResult handle_vault_sync_dry_run(const CommandCall& call) {
    constexpr const auto* ERR = "vault sync dry-run";

    const auto usage = resolveUsage({"vault", "sync", "dry-run"});
    validatePositionals(call, usage);

    const auto eLkp = resolveEngine(call, call.positionals[0], usage, ERR);
    if (!eLkp || !eLkp.ptr) return invalid(eLkp.error);
    const auto engine = eLkp.ptr;

    using Perm = rbac::permission::vault::sync::SyncConfigPermissions;
    if (!rbac::resolver::Vault::has<Perm>({
        .user = call.user,
        .permission = Perm::View,
        .vault_id = engine->vault->id
    })) return invalid("vault sync dry-run: you do not have permission to view this vault's sync plan");

    if (engine->vault->type != VaultType::S3)
        return invalid("vault sync dry-run: S3 cost dry-run is only available for S3 vaults");

    const auto cloud = std::static_pointer_cast<CloudEngine>(engine);
    const bool refreshIndex = hasFlag(call, std::vector<std::string>{"refresh-index", "refresh-remote-index"});
    const bool refreshPricing = hasFlag(call, "refresh-pricing");
    const bool noPricing = hasFlag(call, "no-pricing");

    if (refreshIndex) {
        using ActionPerm = rbac::permission::vault::sync::SyncActionPermissions;
        if (!rbac::resolver::Vault::has<ActionPerm>({
            .user = call.user,
            .permission = ActionPerm::Trigger,
            .vault_id = engine->vault->id
        })) return invalid("vault sync dry-run: you do not have permission to refresh this vault's remote index");
    }

    try {
        const auto which = remoteFromOption(call);
        if (cloud->remotes().size() == 1 || !std::holds_alternative<std::monostate>(which))
            return ok(dryRunText(cloud, vh::vault::remotes::resolve(*cloud, which), refreshIndex, refreshPricing, noPricing));
        // Every bucket has a pass of its own; one that can't be planned says why beside the others.
        std::string out;
        for (const auto& remote : cloud->remotes()) {
            if (!out.empty()) out += "\n\n";
            try {
                out += dryRunText(cloud, *remote, refreshIndex, refreshPricing, noPricing);
            } catch (const std::exception& e) {
                out += "S3 sync dry-run" + ofRemote(*cloud, *remote) + ": " + e.what();
            }
        }
        return ok(out);
    } catch (const std::exception& e) {
        return invalid("vault sync dry-run: " + std::string(e.what()));
    }
}

static std::string syncRunsText(const nlohmann::json& page) {
    const auto& runs = page.at("runs");
    if (runs.empty()) return "No sync runs recorded in this time.\n";
    const auto count = [](const nlohmann::json& run, const char* key) { return std::to_string(run.at(key).get<std::uint64_t>()); };
    Table table({{"ID", Align::Right}, {"STARTED (UTC)"}, {"TOOK", Align::Right}, {"STATUS"}, {"TRIGGER"}, {"BUCKET"},
                 {"OPS", Align::Right}, {"FAILED", Align::Right}, {"CONFLICTS", Align::Right}, {"UP", Align::Right},
                 {"DOWN", Align::Right}});
    std::string why;
    for (const auto& run : runs) {
        const auto& took = run.at("duration_seconds");
        table.add_row({count(run, "id"), timestampToString(run.at("started_at").get<std::time_t>()),
                       took.is_null() ? "-" : std::to_string(took.get<std::uint64_t>()) + "s", run.at("status").get<std::string>(),
                       run.at("trigger").get<std::string>(), run.at("bucket").is_null() ? "-" : run.at("bucket").get<std::string>(),
                       count(run, "num_ops_total"), count(run, "num_failed_ops"), count(run, "num_conflicts"),
                       units::sizeText(run.at("bytes_up").get<std::uint64_t>()),
                       units::sizeText(run.at("bytes_down").get<std::uint64_t>())});
        std::string said;
        for (const char* key : {"error_code", "error_message", "stall_reason"})
            if (!run.at(key).is_null()) said += (said.empty() ? "" : ": ") + run.at(key).get<std::string>();
        // In the words of the codes, and below them the line as it was recorded.
        const auto id = count(run, "id");
        const std::string indent(id.size() + 4, ' ');
        const auto failed = run.at("failed_operations").get<std::vector<nlohmann::json>>();
        if (!run.at("failure").is_null() && run.at("failure").at("code") != "unknown") {
            why += "  " + id + "  " + vh::diag::inWords(run.at("failure").get<vh::diag::Failure>()) + "\n";
            if (!said.empty()) why += indent + said + "\n";
        } else if (!said.empty() || !failed.empty()) {
            why += "  " + id + "  " + (said.empty() ? "Some of its operations failed." : said) + "\n";
        }
        for (const auto& f : failed)
            why += indent + std::to_string(f.at("count").get<std::uint64_t>()) + " x " + f.at("operation").get<std::string>() + ": " +
                   vh::diag::inWords(f.at("failure").get<vh::diag::Failure>()) + "\n";
    }
    auto out = table.render();
    if (!out.ends_with('\n')) out += '\n';
    if (!why.empty()) out += "\nWhat went wrong:\n" + why;
    if (!page.at("next_before").is_null()) out += "There are older ones: --before " + count(page, "next_before") + "\n";
    return out;
}

static CommandResult handle_vault_sync_runs(const CommandCall& call) {
    constexpr const auto* ERR = "vault sync runs";
    const auto usage = resolveUsage({"vault", "sync", "runs"});
    validatePositionals(call, usage);
    const auto vLkp = resolveVault(call, call.positionals[0], usage, ERR);
    if (!vLkp || !vLkp.ptr) return invalid(vLkp.error);

    return runOp(ERR, [&] {
        const auto number = [&](const std::string& key) -> std::optional<std::uint64_t> {
            const auto value = optVal(call, key);
            if (!value) return std::nullopt;
            const auto parsed = parseUInt(*value);
            if (!parsed) throw vh::ops::Invalid("--" + key + " must be a number");
            return *parsed;
        };
        return ops::stats::syncRuns(call.user, vLkp.ptr->id, {.since = epochArg(call, "since"), .until = epochArg(call, "until"),
                                                              .limit = number("limit"), .beforeId = number("before")});
    }, [&](const nlohmann::json& page) { return hasFlag(call, "json") ? page.dump(2) + "\n" : syncRunsText(page); });
}

static CommandResult handle_vault_sync_bucket(const CommandCall& call) {
    constexpr const auto* ERR = "vault sync bucket";
    const auto usage = resolveUsage({"vault", "sync", "bucket"});
    validatePositionals(call, usage);
    const auto eLkp = resolveEngine(call, call.positionals[0], usage, ERR);
    if (!eLkp || !eLkp.ptr) return invalid(eLkp.error);
    const auto vaultId = eLkp.ptr->vault->id;
    const auto id = std::to_string(vaultId);
    const bool again = hasFlag(call, "upload-again");

    namespace rule = vh::ops::bucket_rule;
    rule::Status s;
    try {
        s = again ? rule::resend(call.user, vaultId) : rule::get(call.user, vaultId);
    } catch (const ops::Error& e) {
        return invalid("vault sync bucket: " + std::string(e.what()));
    }
    if (hasFlag(call, "json")) return ok(rule::toJson(s).dump(2));

    const auto title = fmt::format("vault '{}' (ID {}), bucket {}", s.vault_name, s.vault_id, s.bucket);
    const auto size = [](const uint64_t bytes) { return units::sizeText(bytes); };
    if (again) return ok(title + ": every file is being uploaded again. vh vault sync progress " + id + " shows how far it is");
    if (s.state.stopped_at) {
        std::string out = title + " isn't the bucket this vault knew: files that were there are gone, and Vaulthalla's own index with "
                          "them. Syncing stopped " + db::encoding::timestampToString(*s.state.stopped_at) + ". Nothing was removed here.\n";
        if (s.lost.files) {
            out += fmt::format("\nLOST: {} file(s), {}, were only in this bucket. Uploading again doesn't bring them back. If the "
                               "provider kept versions or you have another copy of the bucket, put them back there first:\n",
                               s.lost.files, size(s.lost.bytes));
            for (const auto& [path, bytes] : s.lost_first) out += "  " + path + " (" + size(bytes) + ")\n";
            if (s.lost_first.size() < s.lost.files) out += fmt::format("  and {} more\n", s.lost.files - s.lost_first.size());
        }
        const auto cloud = std::dynamic_pointer_cast<CloudEngine>(eLkp.ptr);
        const bool several = cloud && cloud->remotes().size() > 1;
        return ok(out + fmt::format("\nTo upload every file to it again ({} file(s), {}):  vh vault sync bucket {} --upload-again\n"
                                    "To disconnect the bucket:  {}", s.to_send.files, size(s.to_send.bytes), id,
                                    several ? "vh vault remote remove " + id + " <remote>" : "vh vault detach-remote " + id));
    }
    std::string out = title + "\n";
    if (s.readable) {
        out += "\nWhat changes on one side, the other side follows. Where both changed: " + s.conflict_policy + "\n";
        const auto every = s.list_every_seconds.value_or(0);
        out += "Listed " + (every ? "every " + db::encoding::intervalToString(std::chrono::seconds(every)) : std::string("only by hand")) +
               (s.state.listed_at ? ", last " + db::encoding::timestampToString(*s.state.listed_at) : std::string(", never so far")) + "\n";
    } else {
        out += "\nThe bucket is encrypted, so nobody can change a file there by hand. This server puts back what is missing or damaged.\n";
    }
    if (s.state.joined_at)
        out += "Another server joined this vault " + db::encoding::timestampToString(*s.state.joined_at) + ". What is changed or deleted "
               "there happens here, too; what it deletes goes to the trash. See which: vh vault sync info " + id + "\n";
    if (const auto& u = s.state.unsent)
        out += fmt::format("{} file(s) ({}) had never been sent to the bucket; they have been uploading since {}\n", u->files,
                           size(u->bytes), db::encoding::timestampToString(u->at));
    out += fmt::format("In the last {} days: {} change(s) made in the bucket were taken over, and {} file(s) were put back there\n",
                       s.changes.days, s.changes.followed, s.changes.put_back);
    if (s.conflicts) out += fmt::format("{} file(s) changed on both sides and wait for you: vh sync resolve --list --vault {}\n", s.conflicts, id);
    if (!s.not_taken.total) return ok(out);
    out += fmt::format("\n{} object(s), {}, are not taken over. They stay in the bucket as they are:\n", s.not_taken.total,
                       size(s.not_taken.bytes));
    Table table({{.header = "WHY"}, {.header = "SIZE", .align = Align::Right}, {.header = "SINCE"}, {.header = "NAME", .ellipsize_middle = true}});
    for (const auto& n : s.not_taken.first)
        table.add_row({n.why == "archived" ? "archived" : n.why == "no_space" ? "no space here" : n.why == "budget" ? "over the budget"
                                                                                                                     : "no name for a file",
                       size(n.bytes), db::encoding::timestampToString(n.since), n.key});
    out += table.render();
    if (s.not_taken.first.size() < s.not_taken.total)
        out += fmt::format("and {} more\n", s.not_taken.total - s.not_taken.first.size());
    return ok(out);
}

static CommandResult handle_vault_sync_hybrid(const CommandCall& call) {
    constexpr const auto* ERR = "vault sync hybrid";
    const auto usage = resolveUsage({"vault", "sync", "hybrid"});
    validatePositionals(call, usage);
    const auto eLkp = resolveEngine(call, call.positionals[0], usage, ERR);
    if (!eLkp || !eLkp.ptr) return invalid(eLkp.error);
    const auto vaultId = eLkp.ptr->vault->id;
    const bool yes = hasFlag(call, "yes");

    namespace hybrid = vh::ops::hybrid;
    hybrid::Review r;
    try {
        r = hybrid::review(call.user, vaultId);
        if (yes && r.from != "hybrid") {
            if (r.refused) return invalid("vault sync hybrid: " + *r.refused);
            const hybrid::Ask ask{.plan = r.plan, .cloud = {}, .archived_ok = hasFlag(call, "archived-ok")};
            (void)hybrid::convert(call.user, vaultId, ask);
        }
    } catch (const ops::Error& e) {
        return invalid("vault sync hybrid: " + std::string(e.what()));
    }
    if (hasFlag(call, "json")) return ok(hybrid::toJson(r).dump(2));

    const auto title = fmt::format("vault '{}' (ID {})", r.vault_name, r.vault_id);
    const auto id = std::to_string(vaultId);
    if (r.from == "hybrid") return ok(title + " is hybrid: vh fs store " + id + " shows how each file and folder at its top is stored");
    if (yes) return ok(title + " is hybrid now. No file was moved. vh fs store " + id + " shows how each file and folder at its top "
                               "is stored, and changes it");
    if (r.refused) return ok(title + " can't become hybrid now: " + *r.refused);

    const auto count = [](const hybrid::Count& c) { return fmt::format("{} file(s), {}", c.files, units::sizeText(c.bytes)); };
    std::string out = title + " has the strategy " + r.from + ". As a hybrid vault each file and folder at its top is stored on disk "
                      "or in the cloud as a whole. The change itself moves nothing:\n\n";
    Table table({{.header = "STORED"}, {.header = "FILES", .align = Align::Right}, {.header = "ON DISK NOW", .align = Align::Right},
                 {.header = "TO DOWNLOAD THE REST", .align = Align::Right}, {.header = "NAME", .ellipsize_middle = true}});
    for (const auto& e : r.entries)
        table.add_row({e.cloud ? "cloud" : "disk", count(e.files), count(e.here),
                       e.here.files == e.files.files ? "-" : e.fetch_cost ? *e.fetch_cost + " " + r.currency : "price not known",
                       e.path + (e.folder ? "/" : "")});
    out += r.entries.empty() ? "  The vault is empty.\n" : table.render();
    if (r.hidden) out += fmt::format("\n{} more that you can't see are proposed the same way.\n", r.hidden);
    out += "\nWhat has no file on this server now is proposed as stored in the cloud, anything else as stored on disk. Files of the "
           "latter that aren't here now stay in the bucket until somebody opens them (vh fs store " + id + " <path> disk --yes "
           "downloads them all).\n";
    if (!r.settings.empty()) {
        out += "\nThese settings end, as only files and folders at the top have one:\n";
        for (const auto& s : r.settings) out += "  " + s.path + ": " + (s.keep ? "kept on this server" : "may be freed") + "\n";
    }
    if (r.limit) out += "\nThe limit of " + units::sizeText(*r.limit) + " for this server's disk ends.\n";
    const bool archives = std::ranges::any_of(r.entries, [](const auto& e) { return e.cloud && e.archives; });
    if (archives) {
        out += "\nThe bucket archives files that would be stored there only. Opening one takes a restore first:\n";
        for (const auto& line : r.archived_conditions) out += "  " + line + "\n";
    }
    out += "\nNothing was changed. To go ahead: vh vault sync hybrid " + id + " --yes" + (archives ? " --archived-ok" : "");
    return ok(out);
}

static bool isVaultSyncMatch(const std::string& cmd, const std::string_view input) {
    return isCommandMatch({"vault", "sync", cmd}, input);
}

CommandResult commands::vault::handle_sync(const CommandCall& call) {
    const auto [arg, subcall] = descend(call);
    if (isVaultSyncMatch("outside", arg)) return handle_vault_sync_outside(subcall);   // alone it lists
    if (call.positionals.size() == 1) return handle_vault_sync(call);
    if (isVaultSyncMatch("update", arg)) return handle_vault_sync_update(subcall);
    if (isVaultSyncMatch("reconcile", arg)) return handle_vault_sync_reconcile(subcall);
    if (isVaultSyncMatch("hybrid", arg)) return handle_vault_sync_hybrid(subcall);
    if (isVaultSyncMatch("bucket", arg)) return handle_vault_sync_bucket(subcall);
    if (isVaultSyncMatch("inventory", arg)) return handle_vault_sync_inventory(subcall);
    if (isVaultSyncMatch("events", arg)) return handle_vault_sync_events(subcall);
    if (isVaultSyncMatch("runs", arg)) return handle_vault_sync_runs(subcall);
    if (isVaultSyncMatch("info", arg)) return handle_vault_sync_info(subcall);
    if (isVaultSyncMatch("dry-run", arg) || isVaultSyncMatch("dryrun", arg) || isVaultSyncMatch("plan", arg))
        return handle_vault_sync_dry_run(subcall);

    return unknownSubcommand(call, arg);
}
