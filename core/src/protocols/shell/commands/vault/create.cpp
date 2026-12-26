#include "protocols/shell/commands/vault.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "runtime/Deps.hpp"
#include "config/Registry.hpp"

#include "db/query/vault/Vault.hpp"
#include "db/query/vault/APIKey.hpp"
#include "db/query/identities/User.hpp"

#include "storage/Manager.hpp"
#include "storage/s3/provider/Registry.hpp"

#include "vault/model/Vault.hpp"
#include "vault/model/S3Vault.hpp"
#include "vault/model/APIKey.hpp"
#include "sync/model/LocalPolicy.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "rbac/identities/User.hpp"
#include "db/encoding/interval.hpp"
#include "CommandUsage.hpp"
#include "ops/Upstream.hpp"

#include <algorithm>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <memory>

using namespace vh;
using namespace vh::protocols::shell;

static constexpr const auto* SYNC_STRATEGY_HELP = R"(
Sync Strategy Options:
  hybrid - Each file and folder at the top of the vault is stored on disk (here and in S3) or in the cloud
           (in S3 only), as you choose with `vh fs store`. New ones start on disk. This server decides:
           what somebody else changes in S3 is not taken over. Needs upstream encryption.
  cache  - S3 holds every file, and this server's disk those that are used or kept: others may be freed and are
           downloaded again when somebody opens them. Changes in S3 are taken over.
  sync   - Two-way sync between local and S3. Changes in either location are propagated
           to the other during sync operations.
  mirror - Everything is on this server and in S3. Local changes are uploaded to S3,
           but changes in S3 are not downloaded locally.

)";

static constexpr const auto* LOCAL_CONFLICT_POLICY_HELP = R"(
On-Sync-Conflict Policy Options:
  overwrite  - In case of conflict, overwrite the remote with the local version.
  keep_both  - In case of conflict, keep both versions by renaming the remote.
  ask        - Prompt the user to resolve conflicts during sync operations.
)";

static constexpr const auto* REMOTE_CONFLICT_POLICY_HELP = R"(
On-Sync-Conflict Policy Options:
  keep_local  - In case of conflict, keep the local version and overwrite the remote.
  keep_remote - In case of conflict, keep the remote version and overwrite the local.
  keep_newest - In case of conflict, keep whichever version was modified last.
  ask         - Record the conflict and leave both versions as they are until someone decides
                (`vh sync resolve` or the console's Sync Conflicts page). Everything else keeps
                syncing; a file changed on only one side still syncs normally.

The default is vaults.s3.default_remote_conflict_policy in config.yaml.
)";

static constexpr const auto& SYNC_INTERVAL_HELP = R"(
Sync Interval:

  S3 Vaults: Defines how often the system will synchronize changes between the local cache and the S3 bucket.
  Local Vaults: Sync is primarily event-driven, but this interval sets how often the system checks for filesystem changes.

  ⚠️  S3 Vaults only: Setting a very short interval (e.g., every few seconds) may lead to increased API usage and potential costs.
      Choose an interval that balances timeliness with cost-effectiveness.

  ⚠️  Setting a very short interval may lead to high CPU usage due to frequent filesystem checks.
      Choose an interval that balances timeliness with system performance.

  Format: A number followed by a time unit:
      s - seconds
      m - minutes
      h - hours
      d - days

  Examples:
    30s  - Every 30 seconds
    10m  - Every 10 minutes
    1h   - Every 1 hour
  Default is 15 minutes (15m).
)";

namespace vh::protocols::shell::commands::vault {
    static std::string createdVaultMessage(const ops::vaults::VaultPtr& v) {
        std::string notes;
        if (const auto s3 = std::dynamic_pointer_cast<vh::vault::model::S3Vault>(v))
            notes = storageTierNotes(s3->onlyRemote().api_key_id, s3->onlyRemote().storage_tier_id);
        return "\nSuccessfully created new vault!\n" + to_string(v) + notes;
    }

    static std::string stripLeadingDashes(const std::string& s) {
        size_t pos = 0;
        while (pos < s.size() && s[pos] == '-') ++pos;
        return s.substr(pos);
    }

    // --bucket-mode create|adopt and its options (#237); nullopt for the default "existing" without any of them.
    static std::optional<ops::upstream::Provision> provisionFromOptions(const CommandCall& call) {
        const auto mode = optVal(call, "bucket-mode");
        const bool generate = hasFlag(call, "generate-bucket");
        const bool events = hasFlag(call, "events");
        const auto region = optVal(call, "region");
        const auto eventsPrefix = optVal(call, "events-prefix");
        const auto abortDays = optVal(call, "abort-multipart-days");
        if (!mode && !generate && !events && !region && !eventsPrefix && !abortDays) return std::nullopt;

        ops::upstream::Provision p;
        p.mode = ops::upstream::bucketModeFromString(mode.value_or(generate ? "create" : "existing"));
        if (p.mode == ops::upstream::BucketMode::Existing)
            throw ops::Invalid("--generate-bucket, --region, --events, --events-prefix and --abort-multipart-days need "
                               "--bucket-mode create or adopt");
        if (generate && p.mode != ops::upstream::BucketMode::Create)
            throw ops::Invalid("--generate-bucket only applies to --bucket-mode create");
        p.generate_name = generate;
        p.region = region;
        p.events = events || eventsPrefix.has_value();
        p.events_prefix = eventsPrefix.value_or("");
        if (abortDays) {
            const auto days = parseUInt(*abortDays);
            if (!days) throw ops::Invalid("--abort-multipart-days must be a whole number of days");
            p.lifecycle = ops::upstream::LifecyclePatch{.abort_incomplete_multipart_days = *days};
        }
        return p;
    }

    static CommandResult handle_vault_create_interactive(const CommandCall& call) {
        const auto& io = call.io;
        if (!io) return invalid("vault create --interactive: requires an interactive terminal (stdin is not a TTY, "
                                "or --yes/--non-interactive was given); pass the options as flags instead");

        const auto helpOptions = std::vector<std::string>{"help", "h", "?"};
        const auto isHelp = [&](const std::string& answer) {
            return std::ranges::find(helpOptions, stripLeadingDashes(answer)) != helpOptions.end();
        };

        const auto usage = resolveUsage({"vault", "create"});
        validatePositionals(call, usage);

        ops::vaults::Create req;
        const auto type = io->prompt("Select vault type (local/s3) [local]:", "local");
        if (type == "local") req.type = vh::vault::model::VaultType::Local;
        else if (type == "s3") req.type = vh::vault::model::VaultType::S3;
        else return invalid("vault create: invalid vault type");

        req.name = io->prompt("Enter vault name (required):");
        if (req.name.empty()) return invalid("vault create: vault name is required");
        req.description = io->prompt("Enter vault description (optional):");

        const auto quotaStr = io->prompt("Enter vault quota (e.g. 10G, 500M) or leave blank for unlimited:");
        req.quota = quotaStr.empty() ? 0 : parseSize(quotaStr);

        const auto ownerPrompt = io->prompt("Enter owner user ID or username (leave blank for yourself):");
        req.owner_id = resolveOwner(call, usage)->id;
        if (!ownerPrompt.empty()) {
            const auto ownerLkp = resolveUser(ownerPrompt, "vault create");
            if (!ownerLkp || !ownerLkp.ptr) return invalid(ownerLkp.error);
            req.owner_id = ownerLkp.ptr->id;
        }

        if (req.type == vh::vault::model::VaultType::Local) {
            auto conflictStr = io->prompt(
                "Enter on-sync-conflict policy (overwrite/keep_both/ask) [overwrite] --help for details:", "overwrite");
            while (isHelp(conflictStr)) {
                io->print(LOCAL_CONFLICT_POLICY_HELP);
                conflictStr = io->prompt("Enter on-sync-conflict policy (overwrite/keep_both/ask) [overwrite]:", "overwrite");
            }
            req.sync.conflict_policy = conflictStr;
        } else {
            ops::vaults::S3Spec s3;
            const auto apiKeyStr = io->prompt("Enter API key name or ID (required):");
            if (apiKeyStr.empty()) return invalid("vault create: API key is required for S3 vaults");
            const auto key = parseUInt(apiKeyStr) ? db::query::vault::APIKey::getAPIKey(*parseUInt(apiKeyStr))
                                                  : db::query::vault::APIKey::getAPIKey(apiKeyStr);
            if (!key) return invalid("vault create: API key not found: " + apiKeyStr);
            s3.api_key_id = key->id;

            s3.bucket = io->prompt("Enter S3 bucket name (required):");
            if (s3.bucket.empty()) return invalid("vault create: S3 bucket name is required");
            const auto tiers = storage::s3::provider::describeTiers(
                storage::s3::provider::resolve(key->provider)->storageTiers());
            const std::string ask = "Storage tier [provider default]" + std::string(tiers.empty() ? ":" : " --help for the "
                                                                                    "list:");
            auto tier = io->prompt(ask, "");
            while (!tiers.empty() && isHelp(tier)) {
                io->print(tiers);
                tier = io->prompt(ask, "");
            }
            if (!tier.empty()) s3.storage_tier = tier;

            // Offered defaults are the operator's vaults.s3.* settings (the same ones a non-interactive create gets).
            const auto& remoteDefaults = config::Registry::get().vaults.s3;
            const auto& strategyDefault = remoteDefaults.default_remote_sync_strategy;
            const auto& conflictDefault = remoteDefaults.default_remote_conflict_policy;
            auto strategyStr = io->prompt(
                "Enter sync strategy (hybrid/cache/sync/mirror) [" + strategyDefault + "] --help for details:", strategyDefault);
            while (isHelp(strategyStr)) {
                io->print(SYNC_STRATEGY_HELP);
                strategyStr = io->prompt("Enter sync strategy (hybrid/cache/sync/mirror) [" + strategyDefault + "]:", strategyDefault);
            }
            req.sync.strategy = strategyStr;

            if (strategyStr != "mirror" && strategyStr != "hybrid") {   // they go one way: there is nothing to decide
                auto conflictStr = io->prompt(
                    "Enter on-sync-conflict policy (keep_local/keep_remote/keep_newest/ask) [" + conflictDefault +
                    "] --help for details:", conflictDefault);
                while (isHelp(conflictStr)) {
                    io->print(REMOTE_CONFLICT_POLICY_HELP);
                    conflictStr = io->prompt(
                        "Enter on-sync-conflict policy (keep_local/keep_remote/keep_newest/ask) [" + conflictDefault + "]:",
                        conflictDefault);
                }
                req.sync.conflict_policy = conflictStr;
            }
            s3.encrypt_upstream = io->confirm("Enable upstream encryption? (yes/no) [yes]", false);
            req.s3 = s3;
            req.pricing_source = pricingSourceAnswer(call);
        }

        auto interval = io->prompt("Enter sync interval (e.g. 30s, 10m, 1h) [15m] --help for details:", "15m");
        while (isHelp(interval)) {
            io->print(SYNC_INTERVAL_HELP);
            interval = io->prompt("Enter sync interval (e.g. 30s, 10m, 1h) [15m]:", "15m");
        }
        req.sync.interval = db::encoding::parseSyncInterval(interval);

        return runVaultChange(call, "vault create", [&](const bool accept) {
            auto attempt = req;
            attempt.accept_waiver = accept;
            return ops::vaults::create(call.user, attempt);
        }, createdVaultMessage);
    }

    CommandResult handle_vault_create(const CommandCall& call) {
        if (hasFlag(call, "interactive")) return handle_vault_create_interactive(call);

        const auto usage = resolveUsage({"vault", "create"});
        validatePositionals(call, usage);

        ops::vaults::Create req;
        try {
            req.type = *parseVaultType(call);
            req.name = call.positionals[0];
            req.owner_id = resolveOwner(call, usage)->id;
            req.description = optVal(call, usage->resolveOptional("description")->option_tokens).value_or("");
            req.quota = quotaFromOption(call).value_or(0);
            req.sync = syncPatchFromOptions(call);
            if (req.type == vh::vault::model::VaultType::S3) {
                const auto keyId = apiKeyIdFromOption(call);
                if (!keyId) return invalid("vault create: --api-key is required for S3 vaults");
                const auto provision = provisionFromOptions(call);
                const auto bucket = optVal(call, "bucket");
                const bool generated = provision && provision->generate_name;
                if ((!bucket || bucket->empty()) && !generated)
                    return invalid("vault create: --bucket is required for S3 vaults (or --bucket-mode create --generate-bucket)");
                req.s3 = ops::vaults::S3Spec{.api_key_id = *keyId, .bucket = bucket.value_or(""),
                                             .storage_tier = optVal(call, std::vector<std::string>{"storage-tier", "storage-class"}),
                                             .encrypt_upstream = encryptFromFlags(call),
                                             .provision = provision};
                // Asked on a terminal while no pricing source is chosen (#547); never blocks a scripted create.
                req.pricing_source = pricingSourceAnswer(call);
            } else if (optVal(call, "pricing-source")) {
                return invalid("vault create: --pricing-source only applies to S3 vaults");
            }
        } catch (const ops::Error& e) {
            return invalid("vault create: " + std::string(e.what()));
        }

        // Adoption (#237) is always explicit: the op answers NeedsConfirmation{upstream_adoption} with the admission
        // report until a person accepts it here (or --yes did).
        bool acceptAdoption = hasFlag(call, "yes");
        return runVaultChange(call, "vault create", [&](const bool accept) {
            for (;;) {
                auto attempt = req;
                attempt.accept_waiver = accept;
                if (attempt.s3 && attempt.s3->provision) attempt.s3->provision->accept_adoption = acceptAdoption;
                try {
                    return ops::vaults::create(call.user, attempt);
                } catch (const ops::NeedsConfirmation& e) {
                    if (e.code != ops::upstream::ADOPTION_CONFIRM || acceptAdoption) throw;
                    if (!call.io) {
                        noteConfirmationNeeded(e.code, {"--yes"});
                        throw ops::Invalid(std::string(e.what()) + "\nRe-run with --yes to adopt the bucket.");
                    }
                    if (call.io->prompt(std::string(e.what()) + "\nType ADOPT to adopt this bucket", "no") != "ADOPT")
                        throw ops::Invalid("the adoption was not confirmed; nothing was changed");
                    acceptAdoption = true;
                }
            }
        }, createdVaultMessage);
    }
}
