#include "usages.hpp"
#include "CommandUsage.hpp"

using namespace vh::protocols::shell;

namespace vh::protocols::shell::vault {

static std::shared_ptr<CommandUsage> buildBaseUsage(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    return cmd;
}

static const Positional vaultPos = Positional::WithAliases("vault", "Name or ID of the vault", {"name", "id"},
                                                          contract::gen::ref("vault", {"id", "name"}));

static const Optional localConflictOpt = Optional::Multi("local_conflict",
                                                         "Conflict resolution strategy for local vaults",
                                                         {"on-sync-conflict", "conflict"},
                                                         {"overwrite", "keep_both", "ask"}, "overwrite")
                                         .withLiteralValues();
// The same option on commands that change an existing vault: left out, the vault keeps its policy (no default).
static const Optional localConflictChangeOpt = Optional::Multi("local_conflict",
                                                               "Conflict resolution strategy for local vaults",
                                                               {"on-sync-conflict", "conflict"},
                                                               {"overwrite", "keep_both", "ask"})
                                               .withLiteralValues();
static const Optional syncStrategyOpt = Optional::Multi("sync_strategy",
                                                        "Sync strategy for S3 vaults. hybrid: each file and "
                                                        "folder at the top is stored on disk or in the cloud (vh fs "
                                                        "store); new vaults are hybrid unless config.yaml says "
                                                        "otherwise (vaults.s3.default_remote_sync_strategy), and "
                                                        "cache without upstream encryption. mirror: every file is on "
                                                        "this server and in the bucket; formerly also called sync, which "
                                                        "is still accepted",
                                                        {"sync-strategy", "strategy"}, {"hybrid", "cache", "mirror"})
                                        .withLiteralValues();
static const Optional s3ConflictOpt = Optional::Multi("s3_conflict",
                                                      "Conflict resolution strategy for S3 vaults (new vaults default "
                                                      "to vaults.s3.default_remote_conflict_policy in config.yaml): what "
                                                      "happens to a file that changed here and in the bucket. auto: the newer "
                                                      "one wins, formerly keep_newest. It applies to buckets whose files have "
                                                      "readable names; in an encrypted one nobody changes a file by hand, "
                                                      "and hybrid has no such setting",
                                                      {"on-sync-conflict", "conflict"},
                                                      {"auto", "keep_local", "keep_remote", "ask"})
                                      .withLiteralValues();
static const auto listEveryOpt = Optional::ManyToOne("list_every",
                                                     "How often the bucket is listed, to notice what was changed there by hand (1h, 1d, "
                                                     "or auto: hourly up to 100,000 objects, daily above). 0 lists it only on "
                                                     "request. Not needed while event-driven sync works",
                                                     {"list-every"}, "duration")
                                     .withGen("duration", contract::gen::oneOf({"auto", "1h", "1d", "0"}));

static const auto intervalOpt = Optional::ManyToOne("interval", "Sync interval in seconds (default 5m)", {"interval", "sync-interval"}, "interval")
                                    .withGen("interval", contract::gen::oneOf({"300", "5m", "30m", "1h"}));

static const auto s3BudgetListOpt = Optional::ManyToOne("s3_budget_list",
                                                        "Maximum LIST requests per S3 sync run; use 'unlimited' to clear.",
                                                        {"s3-budget-list"}, "count");
static const auto s3BudgetHeadOpt = Optional::ManyToOne("s3_budget_head",
                                                        "Maximum HEAD requests per S3 sync run; use 'unlimited' to clear.",
                                                        {"s3-budget-head"}, "count");
static const auto s3BudgetGetOpt = Optional::ManyToOne("s3_budget_get",
                                                       "Maximum GET requests per S3 sync run; use 'unlimited' to clear.",
                                                       {"s3-budget-get"}, "count");
static const auto s3BudgetPutOpt = Optional::ManyToOne("s3_budget_put",
                                                       "Maximum PUT requests per S3 sync run; use 'unlimited' to clear.",
                                                       {"s3-budget-put"}, "count");
static const auto s3BudgetCopyOpt = Optional::ManyToOne("s3_budget_copy",
                                                        "Maximum COPY requests per S3 sync run; use 'unlimited' to clear.",
                                                        {"s3-budget-copy"}, "count");
static const auto s3BudgetDeleteOpt = Optional::ManyToOne("s3_budget_delete",
                                                          "Maximum DELETE requests per S3 sync run; use 'unlimited' to clear.",
                                                          {"s3-budget-delete"}, "count");
static const auto s3BudgetDownloadBytesOpt = Optional::ManyToOne("s3_budget_download_bytes",
                                                                 "The most an S3 sync run may download, e.g. 10GB; use 'unlimited' to clear.",
                                                                 {"s3-budget-download-bytes"}, "size");
static const auto s3BudgetPresetOpt = Optional::Multi("s3_budget_preset",
                                                      "Apply an S3 budget preset. Individual budget flags override preset fields.",
                                                      {"s3-budget-preset", "budget-preset"},
                                                      {"conservative", "balanced", "bulk", "unlimited"});
static const auto maxRemoteIndexAgeOpt = Optional::ManyToOne("max_remote_index_age",
                                                             "Maximum age for trusting the local S3 remote index when manifest refresh fails; use 'unlimited' to clear.",
                                                             {"max-remote-index-age", "remote-index-age"}, "duration");

static const auto interactiveFlag = Flag::WithAliases("interactive_mode",
                                                      "Run in interactive mode, prompting for missing information",
                                                      {"interactive", "i"});

static const auto descriptionOpt = Optional::ManyToOne("description", "Description of the vault", {"description", "desc", "d"},
                                                       "description")
                                       .withGen("description", contract::gen::pattern("vault {a}{a}{a}{a}{a}"));

static const auto renameOpt = Optional::ManyToOne("name", "New name of the vault. Its slug, its folder under the mount and its ID stay as they are.",
                                                  {"name"}, "name")
                                  .withGen("name", contract::gen::pattern("vault-{a}{a}{a}{a}{a}{a}{a}{a}"));

static const auto quotaOpt = Optional::Multi(
    "quota", "Storage quota (e.g. 10GB, 500MB). Use 'unlimited' to remove quota.", {"quota", "q"},
    {"size", "unlimited"})
                          .withGen("size", contract::gen::oneOf({"500MB", "10GB", "1TB"}))
                          .withGen("unlimited", contract::gen::constant("unlimited"));

static const auto vaultType = Flag::WithAliases("type", "Type of vault to create", {"local", "s3"});

static const auto owner = Optional::Multi("owner", "User ID or username of the vault owner (required if using name)",
                                          {"owner", "o"},
                                          {"id", "name"})
                             .withGen("id", contract::gen::ref("user", {"id"}))
                             .withGen("name", contract::gen::ref("user", {"name"}));

static const auto vaultOrAll = Positional::WithAliases(
    "vault", "Single vault: ID or name of the vault or 'all' for all vaults",
    {"id", "name", "all"}, contract::gen::ref("vault", {"id", "name"}));

static const auto syncNowFlag = Flag::WithAliases("sync_now", "Immediately synchronize the vault after key rotation",
                                                  {"now", "sync-now", "sync"});

static const auto roleId = Positional::Alias("role_id", "ID of the role to override", "id",
                                             contract::gen::ref("role.vault", {"id", "name"}));

static const auto bitPosition = Positional::Same("bit_position", "Bit position of the permission override to update");
static const auto remoteOpt = Optional::Single(
    "remote", "Which of the vault's buckets, by its remote's name or ID or the bucket's name (vh vault remote list); needed "
              "only with several", "remote", "remote");
static const auto inventoryFileOpt = Option::Single("file", "Path to a local S3 Inventory CSV file.", "file", "path");
static const auto inventorySchemaOpt = Optional::ManyToOne("schema",
                                                           "Comma-separated CSV columns when the inventory file has no header.",
                                                           {"schema"}, "columns");
static const auto inventoryHeaderFlag = Flag::WithAliases("has_header",
                                                          "Treat the first inventory CSV row as a header row.",
                                                          {"has-header", "header"});
static const auto eventFileOpt = Option::Single("file", "Path to an S3 Event Notifications JSON file.", "file", "path");
static const auto allowListScanFlag = Flag::WithAliases("allow_list_scan",
                                                        "Allow a full S3 ListObjectsV2 scan when no LIST budget is configured.",
                                                        {"allow-list-scan"});
static const auto refreshIndexFlag = Flag::WithAliases("refresh_index",
                                                       "Refresh the remote index manifest before planning. Requires sync trigger permission and may issue S3 HEAD/GET requests.",
                                                       {"refresh-index", "refresh-remote-index"});
static const auto refreshPricingFlag = Flag::WithAliases("refresh_pricing",
                                                         "Ask for a price catalog fetch in the background now; this dry-run prices from the catalog already cached.",
                                                         {"refresh-pricing"});
static const auto noPricingFlag = Flag::WithAliases("no_pricing",
                                                    "Skip storage-rate price estimates for this dry-run.",
                                                    {"no-pricing"});

static const auto enableFlag = Flag::Alias("enable", "Enable the override (default)", "enable");
static const auto disableFlag = Flag::Alias("disable", "Disable the override", "disable");
static const auto allowEffectFlag = Flag::Alias("allow", "Make the override an allow", "allow");
static const auto denyEffectFlag = Flag::Alias("deny", "Make the override a deny", "deny");

static const auto regexPattern = Optional::Single("regex_pattern",
                                                  "Glob pattern to scope the override to specific paths (/reports/**)",
                                                  "pattern", "glob")
                                  .withGen("glob", contract::gen::path("/{a}{a}{a}{a}/**"));

static const auto localFlag = Flag::Alias("local_filter", "Show only local vaults", "local");
static const auto s3Flag = Flag::Alias("s3_filter", "Show only S3-backed vaults", "s3");
static const auto accessibleFlag = Flag::Alias("accessible",
                                               "Every vault you can reach (as owner, through a vault role of yours or "
                                               "a group's, or your admin role) with what you can do there: browse "
                                               "(open its files) and manage (its settings). Takes no filters or paging",
                                               "accessible");

static const auto apiKeyOpt = Optional::OneToMany("s3_api_key", "Name or ID of the API key to access the S3 bucket",
                                                  "api-key", {"name", "id"})
                                 .withGen("name", contract::gen::ref("api_key", {"name"}))
                                 .withGen("id", contract::gen::ref("api_key", {"id"}));

static const auto s3BucketOpt = Optional::Single("s3_bucket", "Name of the S3 bucket", "bucket", "name")
                                   .withGen("name", contract::gen::pattern("vh-test-{a}{a}{a}{9}{9}"));
static const auto s3StorageTierOpt = Optional::ManyToOne(
    "s3_storage_tier",
    "Storage tier for files uploaded from now on ('none' or 'default' clears it). AWS S3: standard, standard_ia, "
    "onezone_ia, intelligent_tiering, glacier_ir, glacier, deep_archive. Files in glacier and deep_archive can't be read "
    "from the bucket until a paid restore (vh fs restore) that takes hours, and are billed for at least 90 and 180 days. "
    "Cloudflare R2: standard, infrequent_access.",
    {"storage-tier", "storage-class"},
    "tier");

static const auto s3LocalLimitOpt = Optional::Single(
    "s3_local_limit",
    "How much of the vault may stay on this server's disk ('off', the default, removes the limit). Over it, sync passes free "
    "the least recently used files that every bucket is proven to have; files kept with vh fs keep never count as free to "
    "go. For the sync strategy cache",
    "local-limit", "size|off");

static const auto enableS3Encryption = Flag::On("enable_s3_encrypt",
                                                "Enable upstream encryption for S3 vaults. This is the default.",
                                                {"encrypt"});
// On commands that change an existing vault, encryption changes only when a flag is given.
static const auto enableS3EncryptionChange = Flag::Off("enable_s3_encrypt", "Enable upstream encryption for the S3 vault.",
                                                       {"encrypt"});
static const auto disableS3Encryption = Flag::Off("disable_s3_encrypt", "Disable upstream encryption for S3 vaults.",
                                                  {"no-encrypt"});
static const auto acceptOverwriteWaiver = Flag::Alias("accept_overwrite_waiver",
                                                      "Acknowledge the risks of enabling encryption on an upstream s3 bucket with existing files.",
                                                      "accept-overwrite-waiver");
static const auto acceptDecryptionWaiver = Flag::Alias("accept_decryption_waiver",
                                                       "Acknowledge the risks of disabling encryption on an upstream s3 bucket with existing encrypted files.",
                                                       "accept-decryption-waiver");

// Upstream bucket provisioning (#237), for keys with provider administration enabled (vh upstream admin enable).
static const auto bucketModeOpt = Optional::Single(
    "s3_bucket_mode",
    "existing (bind --bucket as named), create (a new managed bucket; never takes over an existing one) or "
    "adopt (associate an existing bucket after a read-only admission check)",
    "bucket-mode", "existing|create|adopt", "existing")
    .withGen("existing|create|adopt", contract::gen::constant("existing"));
static const auto generateBucketFlag = Flag::Alias(
    "s3_generate_bucket", "With --bucket-mode create: pick an available bucket name", "generate-bucket");
static const auto bucketRegionOpt = Optional::Single(
    "s3_bucket_region",
    "With --bucket-mode create: AWS region or R2 location hint (wnam, enam, weur, eeur, apac, oc). Backblaze B2 buckets "
    "are always created in the key's own region",
    "region", "region")
    .withGen("region", contract::gen::constant("us-east-2"));
static const auto eventsFlag = Flag::Alias(
    "s3_events", "With --bucket-mode create|adopt: turn on event-driven sync for the bucket", "events");
static const auto eventsPrefixOpt = Optional::Single(
    "s3_events_prefix", "With --events: only keys with this prefix", "events-prefix", "prefix")
    .withGen("prefix", contract::gen::pattern("{a}{a}{a}/"));
static const auto abortMultipartOpt = Optional::Single(
    "s3_abort_multipart_days", "With --bucket-mode create|adopt: abort incomplete multipart uploads after N days",
    "abort-multipart-days", "n")
    .withGen("n", contract::gen::intRange(1, 30));
static const auto acceptAdoptionFlag = Flag::Alias(
    "accept_adoption", "With --bucket-mode adopt: accept the admission report without being asked", "yes");

static const GroupedOptions localVaultOpts("Local Vault Options", {localConflictOpt});
static const GroupedOptions localVaultChangeOpts("Local Vault Options", {localConflictChangeOpt});

static const GroupedOptions s3ProvisionOpts("S3 Bucket Provisioning (administrative keys)", {
                                                bucketModeOpt,
                                                generateBucketFlag,
                                                bucketRegionOpt,
                                                eventsFlag,
                                                eventsPrefixOpt,
                                                abortMultipartOpt,
                                                acceptAdoptionFlag
                                            });

// The first S3 upstream's pricing source answer (#547): super admins, recorded only while no source is chosen. On a
// terminal the question is asked (Full Sovereignty is the default answer); without one nothing is asked or blocked.
static const auto pricingSourceOpt = Optional::Single(
    "pricing_source",
    "Where this server may get storage prices from, while not chosen yet: sovereign (Full Sovereignty, the default "
    "answer when asked) or cloud-fallback (Sovereignty with Cloud Fallback). Super admins.",
    "pricing-source", "policy");

static const GroupedOptions s3VaultOpts("S3 Vault Options", {
                                            apiKeyOpt,
                                            s3BucketOpt,
                                            s3StorageTierOpt,
                                            syncStrategyOpt,
                                            s3ConflictOpt,
                                            enableS3Encryption,
                                            disableS3Encryption,
                                            acceptOverwriteWaiver,
                                            acceptDecryptionWaiver,
                                            pricingSourceOpt
                                        });
static const GroupedOptions s3VaultChangeOpts("S3 Vault Options", {
                                                  apiKeyOpt,
                                                  s3BucketOpt,
                                                  s3StorageTierOpt,
                                                  s3LocalLimitOpt,
                                                  syncStrategyOpt,
                                                  s3ConflictOpt,
                                                  enableS3EncryptionChange,
                                                  disableS3Encryption,
                                                  acceptOverwriteWaiver,
                                                  acceptDecryptionWaiver
                                              });

static std::shared_ptr<CommandUsage> create(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"create", "new", "add", "mk"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Create a new vault. Supports local and S3-backed vaults.";
    cmd->positionals = {vaultPos.withGen(contract::gen::freshName("vault_"))};
    cmd->required_flags = {vaultType};
    cmd->optional_flags = {interactiveFlag};
    cmd->optional = {descriptionOpt, quotaOpt, intervalOpt,  owner};
    cmd->groups = {localVaultOpts, s3VaultOpts, s3ProvisionOpts};
    cmd->examples = {
        {"vh vault create myvault --local --desc \"My Local Vault\" --quota 10GB",
         "Create a local vault with a 10 GB quota."},
        {"vh vault create s3vault --s3 --api-key myapikey --bucket mybucket", "Create an S3-backed vault."},
        {"vh vault create media --s3 --api-key aws-admin --bucket-mode create --generate-bucket --region us-east-2",
         "Create the vault on a new managed bucket with a generated name."},
        {"vh vault create media --s3 --api-key r2-admin --bucket-mode create --bucket vh-media --events",
         "Create a managed R2 bucket with event-driven sync."},
        {"vh vault create archive --s3 --api-key aws-admin --bucket legacy-photos --bucket-mode adopt",
         "Adopt an existing bucket (shows the admission report and asks)."},
        {"vh vault create archive-ready --s3 --api-key aws-prod --bucket vaulthalla --storage-tier standard_ia",
         "Create an AWS S3 vault using the provider-local Standard-IA tier for new uploads."},
        {"vh vault create tapes --s3 --api-key aws-prod --bucket vh-tapes --storage-tier deep_archive",
         "Create a vault for large files that are rarely read: they need a paid restore before they can be read."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> update(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"update", "set", "modify", "edit"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Update properties of an existing vault.";
    cmd->positionals = {vaultPos};
    cmd->optional = {renameOpt, descriptionOpt, quotaOpt, intervalOpt, owner};
    cmd->optional_flags = {interactiveFlag};
    cmd->groups = {localVaultChangeOpts, s3VaultChangeOpts};
    cmd->examples = {
        {"vh vault update 42 --desc \"Updated Description\" --quota 20GB",
         "Update the description and quota of the vault with ID 42."},
        {"vh vault update myvault --name archive", "Rename the vault 'myvault' to 'archive'."},
        {"vh vault update myvault --owner alice --api-key newkey --bucket newbucket --sync-strategy mirror "
         "--on-sync-conflict keep_remote",
         "Update multiple properties of the vault named 'myvault' owned by 'alice'."},
        {"vh vault update 42 --owner bob",
         "Give the vault with ID 42 to 'bob' (needs permission to create vaults for him)."},
        {"vh vault update 42 --local-limit 700GB",
         "Free the least recently used files of S3 vault 42 from this server's disk while they take more than 700 GB."},
        {"vh vault update 42 --storage-tier none",
         "Clear an S3 vault storage tier so the provider default is used."}
    };
    return cmd;
}

static const auto deleteNowFlag = Flag::Alias(
    "delete_now",
    "Purge the vault's data right away instead of after vaults.retention_window. Asks once more (--yes confirms). "
    "On a vault already pending deletion, purges it now. The encryption key is still kept for the full key retention window.",
    "now");
static const auto deleteUpstreamFlag = Flag::Alias(
    "delete_upstream", "S3 vaults: also delete every object in the bucket when the vault is purged.", "delete-upstream");
static const auto keepUpstreamFlag = Flag::Alias(
    "keep_upstream", "S3 vaults: keep the bucket's objects (the default without a terminal).", "keep-upstream");
static const auto deleteYesFlag = Flag::Alias(
    "yes", "Don't ask: delete with the given flags (also confirms --now).", "yes");
static const auto acceptKeyLossFlag = Flag::Alias(
    "accept_key_loss",
    "Delete an S3 vault whose encrypted objects stay in the bucket although its key was never exported. Without the key "
    "that data can never be decrypted again: export it first (vh vault keys export).",
    "accept-key-loss");

static const auto mirrorCopyOpt = Optional::ManyToOne(
    "mirror_copy",
    "A vault this server mirrors to a linked server: what happens to its copy there. remove: the mirror removes it "
    "(unless it keeps the vaults this server removes); leave: it keeps it, orphaned. Required for a mirrored vault; "
    "applied when the vault is purged (the mirror is read-only until then, and follows again if the vault is "
    "restored). On a deleted vault it changes the choice.",
    {"mirror-copy"}, "remove|leave").withGen("remove|leave", contract::gen::constant("leave"));

static const auto removeCopiesFlag = Flag::Alias(
    "remove_copies",
    "A vault with opaque copies on linked servers: each copy is removed there when the vault is purged. Required (or "
    "--keep-copies) for such a vault; nothing happens to the copies until the purge, and a restore leaves them as they "
    "were. On a deleted vault it changes the choice.",
    "remove-copies");
static const auto keepCopiesFlag = Flag::Alias(
    "keep_copies",
    "A vault with opaque copies on linked servers: the copies stay where they are after the purge, and the vault can be "
    "recovered from one with vh vault recover --from-copy (nothing is published to them any more; vh mirror opaque end "
    "ends one later). Required (or --remove-copies) for such a vault. On a deleted vault it changes the choice.",
    "keep-copies");

static std::shared_ptr<CommandUsage> remove(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"delete", "remove", "del", "rm"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Delete a vault. It disappears at once and can be restored (vh vault restore) until "
                       "vaults.retention_window ends; then its data is purged. Its encryption key is kept for the key "
                       "retention window. In a terminal it asks how to delete; S3 vaults are asked about their upstream data.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner, mirrorCopyOpt};
    cmd->optional_flags = {deleteNowFlag,     deleteUpstreamFlag, keepUpstreamFlag, deleteYesFlag,
                           acceptKeyLossFlag, removeCopiesFlag,   keepCopiesFlag};
    cmd->examples = {
        {"vh vault delete 42", "Delete the vault with ID 42 (restorable until the retention window ends)."},
        {"vh vault delete myvault --owner alice", "Delete the vault named 'myvault' owned by user 'alice'."},
        {"vh vault delete 42 --now --yes", "Delete vault 42 and purge its data right away, without asking."},
        {"vh vault delete 7 --delete-upstream --yes", "Delete S3 vault 7 and the objects in its bucket when it is purged."},
        {"vh vault delete 3 --mirror-copy remove", "Delete mirrored vault 3 and ask the linked server to remove its copy."},
        {"vh vault delete 5 --keep-copies", "Delete vault 5 and keep its opaque copies, to recover it from one later."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> restore(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"restore", "undelete"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Restore a deleted vault, exactly as it was, while it is pending deletion (until "
                       "vaults.retention_window ends and its purge starts).";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->examples = {
        {"vh vault restore 42", "Restore the deleted vault with ID 42."},
        {"vh vault restore myvault --owner alice", "Restore the deleted vault 'myvault' owned by 'alice'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> recover(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"recover"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description =
        "Rebuild a vault on this instance from its bucket and your recovery material, after the server, database or "
        "TPM that held it are gone (an opaque_v1 vault; design: spec 03 §6). The bucket's encrypted manifest gives back "
        "the files, folders, symlinks, names, trash, provider versions and snapshot records; the recovery kit's seed "
        "unwraps the vault's key envelopes (--kit), and/or a key export supplies keys (--export). A key version is "
        "restored only when the original node's attestation of it verifies against an attestation key your kit or "
        "export pins; anything else stops the restore with salvage_required (--dry-run shows why per version), and "
        "--salvage then re-encrypts what the supplied keys decrypt under a fresh key this node creates, never storing "
        "the supplied keys. Nothing is downloaded beyond headers, the manifest and envelopes until a file is read (the "
        "vault starts in the cache strategy). The kit's checkpoint of this bucket bounds rollback: an older root is "
        "refused unless --accept-rollback. A checkpoint that doesn't say which bucket it is of (an older kit) may be "
        "another bucket's: the report then says verified only when this bucket's history leads back to it. Files are "
        "read by vh on your side (- for standard input). Writes nothing with --dry-run. "
        "From an opaque copy instead of a bucket (--from-copy <link> over the link to the server holding it, while "
        "this server is still the copy's key owner; or --from-dump <archive>, a `vh vault opaque dump` made on that "
        "server and carried here by hand, which needs no link): the vault comes back as a local vault on this server. "
        "Every file of the chosen manifest generation (--generation, default the copy's head) is downloaded and "
        "authenticated before anything is written, and a generation whose content the copy does not hold is refused "
        "with the files it lacks (never restored empty). Keys come exactly as for a bucket (--kit, --export). Over the "
        "link, a copy older than the head this server committed there, or holding another chain, is refused "
        "(host_chain_rolled_back, host_chain_diverged). From a dump (or after this server lost its records) no record "
        "exists: a copy that serves an older generation it still retains can't be told from its latest, and the "
        "report says the freshness is unverified. Version history is not included in a copy. On the server that holds "
        "a kept copy (its link ended: the owner ended it keeping the copy, or the servers were unlinked), --from-held "
        "<copy> claims it in place: the same recovery reads the copy straight from this server's store, and once the "
        "vault is written the opaque copy is gone; a claim that fails at any point leaves the copy exactly as it was. "
        "A copy still linked is refused (opaque_copy_in_use), and so is one being dumped (opaque_vault_busy); super "
        "admins only, never an agent. A claim makes this server hold the vault's keys: you give them to it with the "
        "claim. An orphaned copy a linked server holds (its link ended; `vh mirror opaque orphans <server>` lists the "
        "ones it shows this server) is claimed over the link with --from-orphan <server>:<copy>: this server proves "
        "the vault's key to the holder with claim tokens derived from the key export (--export) or, with a recovery "
        "kit alone (--kit), from the copy's claim envelopes: the token the key owner wrapped to the vault's recovery "
        "recipients, the one thing the holder hands out before a proof, which only a recipient's kit opens (a copy "
        "holding none, published without them, needs the export: opaque_claim_key_missing; a kit none of them is "
        "addressed to is opaque_claim_kit_mismatch). Tokens and envelopes are bound to the holder's identity key as "
        "its orphan listing states it, used only when this server pinned that key for the holder "
        "(opaque_claim_key_unpinned before anything is presented otherwise). The holder compares them with the "
        "verifier the key owner left with the copy (it learns nothing about the key; "
        "wrong attempts are limited) and only then serves the copy to this server for the restore. The copy stays on "
        "the holder as it was. A copy published before claim verifiers can't be claimed over the link "
        "(opaque_claim_unverifiable): a super admin there claims it in place or dumps it. Freshness is unverified, "
        "as for a dump; super admins only, never an agent. With --keep-copy the holder stays the restored vault's "
        "opaque copy: once the vault is written, this server presents the claim token again and the holder re-binds "
        "the copy to it (it pins this server as the copy's key owner and links it), and this server publishes to it "
        "from the head it verified, so the next delivery sends only what changed. A failure at any point leaves "
        "either the orphan as it was or a linked copy; an answer that went missing is settled with the holder once "
        "the link is up. Refused before anything is written for a salvage (opaque_keep_copy_salvage: the vault is "
        "re-keyed and the held objects are not under its keys; offer it afresh instead), a --generation other than the "
        "head (opaque_keep_copy_not_head), an open opaque copy of the vault with that server here "
        "(opaque_already_held) and a holder without it (opaque_not_supported).";
    cmd->optional = {Optional::OneToMany("s3_api_key", "Name or ID of the API key that reaches the bucket (required "
                                         "unless --from-cloud restores a vault kept in managed storage, or the source "
                                         "is an opaque copy)", "api-key",
                                         {"name", "id"})
                         .withGen("name", contract::gen::ref("api_key", {"name"}))
                         .withGen("id", contract::gen::ref("api_key", {"id"})),
                     Optional::Single("s3_bucket", "The bucket holding the vault (with --api-key)", "bucket", "name")
                         .withGen("name", contract::gen::pattern("vh-test-{a}{a}{a}{9}{9}")),
                     Optional::Multi("recovery_kit",
                                     "The recovery kit (vh-recovery kit create): its seed unwraps the vault's key "
                                     "envelopes and its pinned attestation keys anchor them. Read on your side; - for "
                                     "standard input",
                                     {"kit", "recovery-kit"}, {"path"})
                         .withGen("path", contract::gen::constant("kit.json")),
                     Optional::Multi("key_export",
                                     "A key export (vh vault keys export, or a Vaulthalla Desktop backup): its keys, and "
                                     "the attestation public keys it carries as anchors. Read on your side",
                                     {"export", "key-file"}, {"path"})
                         .withGen("path", contract::gen::constant("keys.json")),
                     Optional::ManyToOne("into", "The restored vault's name (default: the name in the manifest)",
                                         {"into", "name"}, "name"),
                     Optional::ManyToOne("vault_uid", "Which vault of the bucket (its uid; default: the kit's)",
                                         {"vault-uid"}, "uid"),
                     owner,
                     Optional::ManyToOne("confirm_name", "The vault's name, confirming a salvage without a terminal",
                                         {"confirm-name"}, "name"),
                     Optional::ManyToOne("from_copy",
                                         "Instead of a bucket: the vault's opaque copy, read over the link (the copy's "
                                         "id or uid, as `vh mirror opaque list` shows it)",
                                         {"from-copy"}, "link"),
                     Optional::ManyToOne("from_dump",
                                         "Instead of a bucket: a dump of the vault's opaque copy (`vh vault opaque "
                                         "dump` on the server holding it). Read on your side and streamed",
                                         {"from-dump"}, "archive"),
                     Optional::ManyToOne("from_held",
                                         "Instead of a bucket: claim a kept opaque copy this server holds (its opaque "
                                         "vault number, as `vh vault opaque list` shows it); its link must have ended",
                                         {"from-held"}, "copy"),
                     Optional::ManyToOne("from_orphan",
                                         "Instead of a bucket: claim an orphaned opaque copy a linked server holds, over "
                                         "the link (<server>:<copy>, as `vh mirror opaque orphans <server>` lists it); "
                                         "proves the vault's key with the recovery kit (the copy's claim envelopes) "
                                         "or a key export (--export)",
                                         {"from-orphan"}, "orphan"),
                     Optional::ManyToOne("generation",
                                         "With an opaque copy: the manifest generation to restore (default: the "
                                         "copy's head, always whole)",
                                         {"generation"}, "number")};
    cmd->optional_flags = {jsonFlag,
                           Flag::Alias("dry_run", "Read the bucket and report what a restore would do; write nothing",
                                       "dry-run"),
                           Flag::Alias("accept_rollback",
                                       "Restore a manifest older than the kit's checkpoint (a possible rollback), or one "
                                       "that contradicts a checkpoint which doesn't say which bucket it is of",
                                       "accept-rollback"),
                           Flag::Alias("salvage",
                                       "Versions that can't be proven: re-encrypt what their keys decrypt under a fresh "
                                       "key; never store the supplied keys",
                                       "salvage"),
                           Flag::Alias("from_cloud",
                                       "Instead of --kit or --export: have the keys relayed through your linked "
                                       "Vaulthalla Cloud account (needs --vault-uid and a terminal). Prints a restore "
                                       "code; approve on vaulthalla.cloud and deliver from a device that holds a "
                                       "recovery recipient after checking it shows the same code",
                                       "from-cloud"),
                           Flag::Alias("keep_copy",
                                       "With --from-orphan: keep the copy on that server as this vault's opaque copy "
                                       "(it is re-bound to this server; the next delivery sends only what changed). "
                                       "Not with a salvage or --generation other than the head",
                                       "keep-copy")};
    cmd->examples = {
        {"vh vault recover --api-key r2-main --bucket finance-vault --kit kit.json --dry-run",
         "Show what a restore of the vault in bucket 'finance-vault' would recover, and how each key version is proven."},
        {"vh vault recover --api-key r2-main --bucket finance-vault --kit kit.json",
         "Restore it here (cache strategy; files are fetched when read)."},
        {"vh vault recover --api-key r2-main --bucket finance-vault --vault-uid 0123456789abcdefghjkmnpqrs --from-cloud",
         "Restore it with keys relayed through Vaulthalla Cloud from your own device (no kit file)."},
        {"vh vault recover --vault-uid 0123456789abcdefghjkmnpqrs --from-cloud",
         "Restore a vault kept in managed storage: this server gets its own key to the vault's bucket from the account."},
        {"vh vault recover --api-key 3 --bucket finance-vault --kit kit.json --export keys.json --into finance-restored",
         "Use a key export too, and give the restored vault another name."},
        {"vh vault recover --from-copy 7 --kit kit.json --dry-run",
         "Show what a restore from opaque copy 7 would recover, and whether the copy holds all of it."},
        {"vh vault recover --from-dump opaque-vault.tar --kit kit.json",
         "Restore a vault from a dump of its opaque copy, carried here from the server that held it."},
        {"vh vault recover --from-held 12 --kit kit.json",
         "Claim kept opaque copy 12 held here: restore it as a vault of this server, which then holds its keys."},
        {"vh vault recover --from-orphan vps:12 --kit kit.json",
         "Claim orphaned opaque copy 12 that linked server \"vps\" holds: prove the vault's key with the kit, restore "
         "it here."},
        {"vh vault recover --from-orphan vps:12 --kit kit.json --export keys.json",
         "The same with a key export: its current key version proves the claim (a copy without claim envelopes)."},
        {"vh vault recover --from-orphan vps:12 --kit kit.json --keep-copy",
         "Claim it and keep \"vps\" as this vault's opaque copy: nothing is uploaded again."}
    };
    return cmd;
}

// ---- replicated vaults (experimental: sync.replicas.experimental; design/cloud/mirrors.md) -------------------------

static std::shared_ptr<CommandUsage> join(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"join"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description =
        "EXPERIMENTAL (needs sync.replicas.experimental: true). Make this server one more writer of a vault another "
        "server keeps in a bucket: both then sync the same vault through the bucket. The keys come from your recovery "
        "kit (--kit; no cloud needed) or, with --from-cloud, relayed through your linked Vaulthalla Cloud account. "
        "Every key version must be proven by an attestation key your material pins, as for vh vault recover; the "
        "vault is built here from the bucket's manifest with nothing downloaded until a file is read, and this "
        "server's first manifest root adds it to the vault's writers, keeping the others. Super admins only, from this "
        "host's CLI or a paired device. Refused for a vault that already has 3 writers, a bucket without conditional "
        "writes (Backblaze B2, which orders versions by upload start: a second writer's root could land below one "
        "already settled), a recovery recipient this server can't hold too, and a vault this server "
        "already holds. A replicated vault doesn't rotate its key: remove the other replicas first.";
    cmd->optional = {Optional::ManyToOne("s3_api_key",
                                         "Name or ID of this server's API key that reaches the bucket (with --kit, or "
                                         "--from-cloud for a bucket that isn't managed storage; a managed bucket's key "
                                         "comes from the cloud)",
                                         {"api-key"}, "name")
                         .withGen("name", contract::gen::ref("api_key", {"name"})),
                     Optional::ManyToOne("s3_bucket", "The bucket holding the vault", {"bucket"}, "name")
                         .withGen("name", contract::gen::pattern("vh-test-{a}{a}{a}{9}{9}")),
                     Optional::Multi("recovery_kit",
                                     "The recovery kit (vh-recovery kit create) enrolled in the vault: its seed unwraps "
                                     "the key envelopes and its pinned attestation keys prove them. Read on your side; "
                                     "- for standard input",
                                     {"kit", "recovery-kit"}, {"path"})
                         .withGen("path", contract::gen::constant("kit.json")),
                     Optional::ManyToOne("vault_uid", "Which vault of the bucket (its uid; default: the kit's)",
                                         {"vault-uid"}, "uid")};
    cmd->optional_flags = {jsonFlag,
                           Flag::Alias("dry_run", "Read the bucket and report what the join would do; write nothing",
                                       "dry-run"),
                           Flag::Alias("from_cloud",
                                       "Instead of --kit: have the keys relayed through your linked Vaulthalla Cloud "
                                       "account (needs --vault-uid and a terminal)",
                                       "from-cloud")};
    cmd->examples = {
        {"vh vault join --api-key r2-office --bucket finance-vault --kit kit.json --dry-run",
         "Show what joining the vault in bucket 'finance-vault' would do."},
        {"vh vault join --api-key r2-office --bucket finance-vault --kit kit.json",
         "Join it: this server becomes one more writer of the vault."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> leave(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"leave"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description =
        "EXPERIMENTAL (needs sync.replicas.experimental: true). Take this server out of a replicated vault: it "
        "publishes a manifest root without itself, turns the vault's sync off, and keeps its copy here as it is "
        "(--keep-local: files never fetched stay readable from the bucket) or deletes it from this server "
        "(--delete-local; the bucket and the other writers are untouched). The last writer can't leave: delete or "
        "detach the vault instead. Super admins only.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->optional_flags = {jsonFlag,
                           Flag::Alias("keep_local", "Keep this server's copy (sync off)", "keep-local"),
                           Flag::Alias("delete_local", "Delete this server's copy (never the bucket's objects)",
                                       "delete-local")};
    cmd->examples = {{"vh vault leave finance --owner alice --delete-local",
                      "Stop writing alice's vault 'finance' here and delete it here."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> replica_remove(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"remove", "rm"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description =
        "EXPERIMENTAL. Drop another server (a dead replica) from a replicated vault's writers: this server publishes a "
        "manifest root without it. If that server still runs, its next publish is refused and it stops. Once this "
        "server is the only writer, the vault is solo again and may rotate its key. Super admins only.";
    cmd->positionals = {vaultPos, Positional::Alias("node", "The writer's node id (vh vault sync info lists them)",
                                                    "node", contract::gen::constant("0123abcd-node"))};
    cmd->optional = {owner};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh vault replica remove finance 4e67fd52-5643-4f06-9616-8260bb94c931 --owner alice",
                      "Drop that server from the writers of alice's vault 'finance'."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> replica(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"replica"};
    cmd->description = "EXPERIMENTAL. The writers of a replicated vault (vh vault sync info shows them).";
    cmd->subcommands = {replica_remove(cmd->weak_from_this())};
    return cmd;
}

static std::shared_ptr<CommandUsage> deleted(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"deleted", "trash"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "List deleted vaults: pending (restorable), being purged, and purged ones whose encryption key "
                       "is still kept. Warns about encrypted upstream data whose key was never exported.";
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {
        {"vh vault deleted", "List deleted vaults you could restore or purge."},
        {"vh vault deleted --json", "The same, as JSON."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> info(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"info", "show", "get"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Display detailed information about a vault.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->examples = {
        {"vh vault info 42", "Show information for the vault with ID 42."},
        {"vh vault info myvault --owner alice", "Show information for the vault named 'myvault' owned by user 'alice'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> list(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "List the vaults your admin role lets you view (--accessible: every vault you can reach).";
    cmd->optional_flags = {localFlag, s3Flag, jsonFlag, accessibleFlag};
    cmd->optional = listQueryOptions();
    cmd->examples = {
        {"vh vaults", "List the vaults your admin role lets you view."},
        {"vh vaults --local", "List only local vaults."},
        {"vh vaults --s3 --limit 5", "List up to 5 S3-backed vaults."},
        {"vh vault list --accessible", "Every vault you can reach, how, and whether you can browse or manage it."},
        {"vh vault list --accessible --json", "The same as JSON (storage.vault.accessible.list's rows)."}
    };
    return cmd;
}

// Assigning and removing a vault role names a linked server too (--peer); its path
// overrides stay a user's or a group's (subjectOption).
const auto roleSubjectOption =
    Option::Multi("subject",
                  "The user or group the command is targeting, or a linked server (--peer: its number from `vh peer "
                  "list`, node id, name or key; its role on this vault, implicit_deny for no access)",
                  {"user", "u", "group", "g", "peer"}, {"id", "name"})
        .withGen("id", contract::gen::ref("subject", {"id"}))
        .withGen("name", contract::gen::ref("subject", {"name"}));

static std::shared_ptr<CommandUsage> role_assign(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"assign"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Assign a role to a user, a group or a linked server (--peer) for a specific vault.";
    cmd->positionals = {vaultPos, roleId};
    cmd->required = {roleSubjectOption};
    cmd->optional = {owner};
    cmd->examples = {
        {"vh vault role assign 42 read-only -u bob", "Add user 'bob' to the 'read-only' role for the vault with ID 42."},
        {"vh vault role assign myvault read-write --group developers --owner alice",
         "Add group 'developers' to the 'read-write' role for the vault named 'myvault' owned by 'alice'."},
        {"vh vault role assign 42 implicit_deny --peer vps",
         "Linked server 'vps' gets no access to vault 42, whatever its link's default (vh peer policy)."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> role_unassign(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"unassign", "remove", "rm-assn"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Remove a role assignment from a user, a group or a linked server (--peer: it falls back to "
                       "its link's default) for a specific vault.";
    cmd->positionals = {vaultPos, roleId};
    cmd->required = {roleSubjectOption};
    cmd->optional = {owner};
    cmd->examples = {
        {"vh vault role unassign 42 read-only -u bob",
         "Remove user 'bob' from the 'read-only' role for the vault with ID 42."},
        {"vh vault role unassign myvault read-write --group developers --owner alice",
         "Remove group 'developers' from the 'read-write' role for the vault named 'myvault' owned by 'alice'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> role_override_add(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"add", "new", "create", "mk"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Add path-scoped permission overrides (--allow-<perm> / --deny-<perm>, see 'vh permission vault') "
                       "to the vault role assigned to a user or group.";
    cmd->positionals = {vaultPos, roleId};
    cmd->required = {subjectOption};
    cmd->optional_flags = {enableFlag, disableFlag};
    cmd->optional = {regexPattern, owner};
    cmd->option_prefixes = {"allow-", "deny-"};
    cmd->examples = {
        {R"(vh vault role override add 42 read-only -u bob --allow-files-download --pattern "/reports/**")",
         "Allow user 'bob' to download files under /reports in the vault with ID 42."},
        {R"(vh vault role override add myvault read-write --group developers --deny-files-delete --pattern "/sensitive/**" --owner alice)",
         "Deny group 'developers' from deleting files under /sensitive in the vault 'myvault' owned by 'alice'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> role_override_update(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"update", "set", "modify", "edit"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Update an override (by ID) on the vault role assigned to a user or group.";
    cmd->positionals = {vaultPos, roleId, bitPosition};
    cmd->required = {subjectOption};
    cmd->optional_flags = {allowEffectFlag, denyEffectFlag, enableFlag, disableFlag};
    cmd->optional = {regexPattern, owner};
    cmd->examples = {
        {R"(vh vault role override update 42 read-only 7 -u bob --deny --pattern "/reports/*.exe")",
         "Make override 7 for user 'bob' on vault 42 a deny for .exe files under /reports."},
        {R"(vh vault role override update myvault read-write 3 --group developers --disable --owner alice)",
         "Disable override 3 for group 'developers' on the vault 'myvault' owned by 'alice'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> role_override_remove(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"remove", "del", "rm"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Remove a permission override (by bit position) from a user or group in a specific vault role.";
    cmd->positionals = {vaultPos, roleId, bitPosition};
    cmd->required = {
        Option::Multi("subject", "Specify the user or group whose override to remove", {"user", "u", "group", "g"},
                      {"id", "name"})
    };
    cmd->optional = {
        Optional::Multi("owner", "User ID or username of the vault owner (required if using name)", {"owner", "o"},
                        {"id", "name"})
    };
    cmd->examples = {
        {"vh vault role override remove 42 read-only 5 -u bob",
         "Remove the bit-5 override for user 'bob' in vault 42 on role 'read-only'."},
        {"vh vault role override rm myvault read-write 3 --group developers --owner alice",
         "Remove the bit-3 override for group 'developers' in 'myvault' owned by 'alice'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> role_override_list(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "List permission overrides for a user or group in a specific vault role.";
    cmd->positionals = {vaultPos, roleId};
    cmd->required = {subjectOption};
    cmd->optional = {owner};
    cmd->examples = {
        {"vh vault role override list 42 read-only -u bob",
         "List all overrides for user 'bob' in role 'read-only' on vault 42."},
        {"vh vault role override ls myvault read-write --group developers --owner alice",
         "List all overrides for group 'developers' in 'myvault' (owner 'alice') on role 'read-write'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> role_override(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"override", "o"};
    cmd->description = "Manage permission overrides for users or groups in a specific vault role.";
    cmd->examples = {
        {R"(vh vault role override add 42 read-only -u bob --allow-files-download --pattern "/reports/**")",
         "Allow user 'bob' to download files under /reports in vault 42, on top of 'read-only'."},
        {R"(vh vault role override add myvault read-write --group developers --deny-files-delete --pattern "/sensitive/**" --owner alice)",
         "Deny 'developers' from deleting files under /sensitive in 'myvault' (owner 'alice')."}
    };
    cmd->subcommands = {
        role_override_add(cmd->weak_from_this()),
        role_override_update(cmd->weak_from_this()),
        role_override_remove(cmd->weak_from_this()),
        role_override_list(cmd->weak_from_this())
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> role_list(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "List all role assignments for a specific vault.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->examples = {
        {"vh vault role list 42", "List all role assignments for the vault with ID 42."},
        {"vh vault role list myvault --owner alice",
         "List all role assignments for the vault named 'myvault' owned by 'alice'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> vrole(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"role", "r"};
    cmd->pluralAliasImpliesList = true;
    cmd->description = "Manage vault role assignments and permission overrides.";
    cmd->examples = {
        {"vh vault role assign 42 read-only -u bob", "Add user 'bob' to the 'read-only' role for the vault with ID 42."},
        {"vh vault role remove myvault read-write --group developers --owner alice",
         "Remove group 'developers' from the 'read-write' role for the vault named 'myvault' owned by 'alice'."},
        {R"(vh vault role override add 42 read-only -u bob --allow-files-download --pattern "/reports/**")",
         "Allow user 'bob' to download PDF files in the vault with ID 42, overriding the 'read-only' role."},
        {"vh vault role list myvault --owner alice",
         "List all role assignments for the vault named 'myvault' owned by 'alice'."}
    };
    cmd->subcommands = {
        role_list(cmd->weak_from_this()),
        role_override(cmd->weak_from_this()),
        role_assign(cmd->weak_from_this()),
        role_unassign(cmd->weak_from_this())
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> key_export(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"export"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Export an encryption key for a specific vault. --output is written by the daemon, so it must "
                       "be an absolute path; the file is created with mode 0600. Retired key versions that recoverable "
                       "data (snapshots, local versions, provider object versions) still needs are included under "
                       "historical_keys.";
    cmd->positionals = {vaultOrAll};
    cmd->optional = {gpgRecipient, outputFile, owner};
    cmd->examples = {
        {"vh vault keys export 42 --output /var/lib/vaulthalla/keyfile.pem --recipient ABCDEF1234567890",
         "Export the encryption key for the vault with ID 42 to '/var/lib/vaulthalla/keyfile.pem', encrypted for the GPG recipient with fingerprint 'ABCDEF1234567890'."},
        {"vh vault keys export myvault --owner alice --output /var/lib/vaulthalla/myvault_key.pem",
         "Export the encryption key for the vault named 'myvault' owned by 'alice' to '/var/lib/vaulthalla/myvault_key.pem' (unencrypted)."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> key_inspect(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"inspect", "info", "show"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Show encryption key metadata (version, creation and rotation state) for a vault. "
                       "Never prints key material.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->examples = {
        {"vh vault keys inspect 42", "Show key metadata for the vault with ID 42."},
        {"vh vault keys inspect myvault --owner alice", "Show key metadata for 'myvault' owned by 'alice'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> key_status(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"status"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Show each vault's key backup state: the current key version and its key check (a public "
                       "fingerprint, never key material), the last exported version, whether a rotation is under way, "
                       "and every key version the vault still needs (current, an unfinished rotation's outgoing key, "
                       "retired versions recovery data references). Deleted vaults within key retention are included.";
    cmd->positionals = {vaultOrAll};
    cmd->optional = {owner};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {
        {"vh vault keys status all", "Key backup state of every vault."},
        {"vh vault keys status 42 --json", "The same for the vault with ID 42, as JSON."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> key_import(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"import"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Recover a vault's keys from a key export (vh vault keys export, or a Vaulthalla Desktop backup) "
                       "when this host can no longer unseal them or no longer holds them: after the vault master was "
                       "lost or replaced, or a database restored from an older backup. Import is a recovery mechanism, "
                       "never a way to set a key: it restores only key versions the vault had, proven by this node's "
                       "signed attestation in the export (or a key this host still holds); a key this host can still "
                       "unseal is never replaced, and a version the vault has no record of is refused. A version that "
                       "can't be proven (an export from before attestations, another node's key) is reported as "
                       "needing salvage: --salvage re-encrypts every file the supplied key decrypts under a fresh key "
                       "this host creates and reports the rest as unrecoverable; the supplied key is never stored. The "
                       "file is read by vh on your side (--file -: standard input; decrypt a GPG export first). "
                       "Writing asks you to type the vault's name (--confirm-name without a terminal). Deleted vaults "
                       "that are still restorable can be recovered (not salvaged).";
    cmd->positionals = {vaultPos};
    cmd->optional = {Optional::Multi("key_file", "The key export to read (on your side; - for standard input)",
                                     {"file", "f"}, {"path"})
                         .withGen("path", contract::gen::constant("keys.json")),
                     Optional::Multi("recovery_kit",
                                     "Instead of --file: a recovery kit (vh-recovery kit create). Its seed unwraps the "
                                     "vault's key envelopes from the vault's bucket; only versions this node attested "
                                     "are restored. Read on your side; - for standard input",
                                     {"recovery-kit", "kit"}, {"path"})
                         .withGen("path", contract::gen::constant("kit.json")),
                     owner,
                     Optional::ManyToOne("confirm_name", "The vault's name, confirming the import without a terminal",
                                         {"confirm-name"}, "name")};
    cmd->optional_flags = {jsonFlag,
                           Flag::Alias("salvage",
                                       "Best effort for versions that can't be proven: re-encrypt what their key "
                                       "decrypts under a fresh key; never store the supplied key",
                                       "salvage")};
    cmd->examples = {
        {"vh vault keys import 12 --file vault-12-keys.json", "Recover vault 12's keys from an export (asks to confirm)."},
        {"vh vault keys import archive --owner alice --file - --confirm-name archive",
         "Read the export from standard input (e.g. piped from gpg --decrypt, so the keys never touch disk)."},
        {"vh vault keys import 12 --file old-export.json --salvage",
         "Salvage vault 12's files with keys this node can't attest (asks to confirm; prints a report)."},
        {"vh vault keys import 12 --recovery-kit kit.json",
         "After the vault master was lost: recover vault 12's keys from its recovery envelopes with the kit's seed."}
    };
    return cmd;
}

static const Positional grantPos = Positional::Same("grant_id", "The recovery recipient's grant id (vh vault keys "
                                                                "recipient list)",
                                                    contract::gen::ref("vault.recipient", {"grant_id"}));

static std::shared_ptr<CommandUsage> key_recipient_list(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "List the vault's recovery recipients (revoked ones included), the key versions wrapped to each "
                       "and the vault's recovery state (D2): whether a recipient or a current export covers it, or it is "
                       "recovery_material_missing. Public keys only, never key material.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh vault keys recipient list 42", "Recovery recipients of the vault with ID 42."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> key_recipient_add(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"add", "enroll"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Enroll a recovery recipient on a vault: an X25519 public key from a recovery kit made on your "
                       "own device (vh-recovery kit create), or with --account-key the recovery "
                       "key this server pinned for its linked account (vh cloud key status). The daemon wraps every key "
                       "version the vault holds, and every future one at rotation, to it as KEV1 envelopes in the "
                       "vault's own bucket (a local vault: this server's database), so the vault can be recovered with "
                       "the kit after this host's database or TPM is lost. The server only ever sees the public key; "
                       "recovery stays under your control.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner,
                     Optional::Multi("public_key", "The recipient's X25519 public key (base64 or 64 hex digits)",
                                     {"public-key", "key"}, {"key"})
                         .withGen("key", contract::gen::constant("9jB0b7LvRAo3+fTz//m8OhJQkp39Kcd1PjiFpjtmrTs=")),
                     Optional::ManyToOne("label", "A name you recognize the kit by", {"label"}, "label")};
    cmd->optional_flags = {jsonFlag, Flag::WithAliases("account_key", "Add the linked account's pinned recovery key "
                                                                      "instead of a public key", {"account-key"})};
    cmd->examples = {{"vh vault keys recipient add 42 --public-key 9jB0b7LvRAo3+fTz//m8OhJQkp39Kcd1PjiFpjtmrTs= "
                      "--label \"Recovery kit 2026-11\"",
                      "Enroll the kit's public key on vault 42 and wrap its keys to it."},
                     {"vh vault keys recipient add 42 --account-key",
                      "Wrap vault 42's keys to the account recovery key this server pinned."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> key_recipient_revoke(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"revoke", "remove", "rm"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Revoke a recovery recipient: no new envelopes are written for it. Access it already has is not "
                       "revoked (its envelopes keep unwrapping the key versions they cover): rotate the vault's key "
                       "(vh vault keys rotate) to cut it off from new data; the command says when that is needed.";
    cmd->positionals = {vaultPos, grantPos};
    cmd->optional = {owner};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh vault keys recipient revoke 42 79y1x7s0pkawdszr14d2pf2dbr",
                      "Stop wrapping vault 42's keys to that recipient."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> key_recipient(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"recipient", "recipients"};
    cmd->pluralAliasImpliesList = true;
    cmd->description = "Manage a vault's recovery recipients: customer-held public keys its key versions are wrapped "
                       "to (design: spec 03 §5).";
    cmd->examples = {{"vh vault keys recipient list 42", "Recovery recipients of the vault with ID 42."}};
    cmd->subcommands = {
        key_recipient_list(cmd->weak_from_this()),
        key_recipient_add(cmd->weak_from_this()),
        key_recipient_revoke(cmd->weak_from_this())
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> key_rotate(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"rotate", "renew"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Start an encryption key rotation for a vault (or 'all'). Existing data is re-encrypted by "
                       "the next sync; a vault whose rotation is already pending is reported, not rotated again. For a "
                       "vault with several buckets or with archived objects it first only reports what would be uploaded, "
                       "downloaded and rewritten in each bucket and what that costs: --yes starts it.";
    cmd->positionals = {vaultOrAll};
    cmd->optional = {owner};
    cmd->optional_flags = {syncNowFlag,
                           Flag::Alias("yes", "Start; without it, a rotation in a vault with several buckets or archived "
                                              "objects is only reported", "yes")};
    cmd->examples = {
        {"vh vault keys rotate 42 --sync-now",
         "Rotate the encryption key for the vault with ID 42 and immediately sync."},
        {"vh vault keys rotate myvault --owner alice",
         "Rotate the encryption key for the vault named 'myvault' owned by 'alice'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> key(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"key", "keys", "k"};
    cmd->pluralAliasImpliesList = true;
    cmd->description = "Manage encryption keys for vaults.";
    cmd->examples = {
        {"vh vault keys export 42 --output /var/lib/vaulthalla/keyfile.pem --recipient ABCDEF1234567890",
         "Export the encryption key for the vault with ID 42 to '/var/lib/vaulthalla/keyfile.pem', encrypted for the GPG recipient with fingerprint 'ABCDEF1234567890'."},
        {"vh vault keys rotate myvault --owner alice",
         "Rotate the encryption key for the vault named 'myvault' owned by 'alice'."}
    };
    cmd->subcommands = {
        key_status(cmd->weak_from_this()),
        key_export(cmd->weak_from_this()),
        key_import(cmd->weak_from_this()),
        key_rotate(cmd->weak_from_this()),
        key_inspect(cmd->weak_from_this()),
        key_recipient(cmd->weak_from_this())
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> format_status(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"status"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Show the progress of the local format conversion: how many live files and recovery blobs "
                       "(snapshots, local versions, upstream backlog) of each vault are still in the legacy "
                       "encryption format and how many bytes they hold, the conversion's state (converted, pending, "
                       "converting, blocked by a key rotation or salvage, disabled) and what its last pass did. The "
                       "conversion runs in the background (vaults.format_conversion in config.yaml), never rotates a "
                       "key and verifies every item before the legacy form is removed. A cloud vault that encrypts "
                       "upstream converts its live files with the bucket's layout migration instead (vh vault migrate-layout).";
    cmd->positionals = {vaultOrAll};
    cmd->optional = {owner};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {
        {"vh vault format status all", "Conversion progress of every vault."},
        {"vh vault format status 42 --json", "The same for the vault with ID 42, as JSON."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> vault_format(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"format"};
    cmd->description = "Inspect the at-rest format of vault content (legacy GCM or VHF1).";
    cmd->examples = {{"vh vault format status all", "Conversion progress of every vault."}};
    cmd->subcommands = {format_status(cmd->weak_from_this())};
    return cmd;
}

static std::shared_ptr<CommandUsage> storage_probe(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"probe"};
    cmd->effect = CommandEffect::Write;
    cmd->description =
        "Find out what the vault's bucket supports for writes that must never overwrite another writer's object, and "
        "record it. The probe writes a few bytes under .vaulthalla/probe/ (about ten requests): it checks that a "
        "conditional PUT (If-None-Match, If-Match) is honoured, rejected or silently ignored, that the bucket keeps "
        "object versions, and that a GET with If-Match is honoured, then deletes exactly the versions it wrote. "
        "Buckets that support conditional writes (AWS S3, Cloudflare R2) keep publishing as before. On a bucket "
        "without them that keeps object versions (Backblaze B2), every manifest object is written without "
        "conditions and the encrypted manifest's root is published as a new version of .vaulthalla/root, which "
        "costs one version listing more per publish; keep every version under .vaulthalla/ there (no lifecycle "
        "rule that removes old versions). On a bucket with neither, a vault with opaque storage can't publish its "
        "manifest and its sync stalls with that reason. Every bucket is probed when a vault is created on it or "
        "moved to it, and an older binding on its first use; run this after the endpoint or the provider changed, "
        "or when a vault reports bucket_capability_changed. Refused on a protected bucket.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner, remoteOpt};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {
        {"vh vault storage probe finance", "Probe the bucket of vault 'finance' and show what it supports."},
        {"vh vault storage probe 42 --json", "The same for the vault with ID 42, as JSON."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> vault_storage(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"storage"};
    cmd->description = "What the vault's bucket supports (conditional writes, object versions).";
    cmd->examples = {{"vh vault storage probe finance", "Probe the bucket of vault 'finance'."}};
    cmd->subcommands = {storage_probe(cmd->weak_from_this())};
    return cmd;
}

static std::shared_ptr<CommandUsage> remote_attach(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"attach"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description =
        "Turn a local vault into an S3 or R2 vault in place: the vault keeps its ID, keys, permissions, shares and "
        "files, and its content is uploaded to the bucket you name as encrypted objects under opaque names. Only an "
        "operator starts it. The bucket must be empty (every object version and delete marker counts) and no other "
        "vault may use it; the vault must hold no content in a legacy format (vh vault format status) and must have "
        "recovery material that does not depend on this host: a recovery recipient (vh vault keys recipient add) or "
        "an export of the current key (vh vault keys export). The bucket is probed first for what it supports "
        "(vh vault storage probe describes the probe); the cost is estimated and checked against the price budget "
        "(--accept-unpriced when it can't be priced). The upload then runs in the background and resumes after a "
        "restart, while the vault stays local and in use: files that change meanwhile are sent again. Every upload is "
        "verified, the vault's encrypted manifest is published and read back from the bucket, and only then does the "
        "vault switch to its bucket in one step, starting in the cache sync strategy with every file still on disk. "
        "If anything fails before that, the vault is still local and untouched: run the command again with the same "
        "API key and bucket to resume, or abort it. A key rotation asked for meanwhile waits until the attach has "
        "ended. Earlier local versions and snapshots stay local recovery points; the bucket's history starts here.";
    cmd->positionals = {vaultPos};
    cmd->required = {Option::OneToMany("s3_api_key", "Name or ID of the API key that reaches the bucket", "api-key",
                                       {"name", "id"})
                         .withGen("name", contract::gen::ref("api_key", {"name"}))
                         .withGen("id", contract::gen::ref("api_key", {"id"})),
                     Option::Single("s3_bucket", "The empty bucket the vault's content goes to", "bucket", "name")
                         .withGen("name", contract::gen::pattern("vh-test-{a}{a}{a}{9}{9}"))};
    cmd->optional = {owner, s3StorageTierOpt, pricingSourceOpt};
    cmd->optional_flags = {jsonFlag,
                           Flag::Alias("accept_unpriced", "Start even when the cost can't be priced", "accept-unpriced")};
    cmd->examples = {
        {"vh vault remote attach finance --api-key r2-main --bucket finance-vault",
         "Upload vault 'finance' to the empty bucket 'finance-vault' and switch it over once everything is verified."},
        {"vh vault remote attach 42 --api-key 3 --bucket finance-vault --accept-unpriced",
         "The same for the vault with ID 42, accepting a cost that can't be priced."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> remote_detach(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"detach"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description =
        "Turn an S3 or R2 vault into a local vault in place: the vault keeps its ID, keys, permissions, shares and "
        "files, and from then on its content lives only on this host. Only an operator starts it. In the background, "
        "every file without a local copy is fetched from the bucket (each fetch is checked against the price budget), "
        "every local copy is authenticated against the generation the catalog records, and every recovery envelope is "
        "copied from the bucket into the database, where a local vault keeps them. Files that change meanwhile are "
        "checked again. Only then does the vault switch to local storage in one step; until then it stays an S3 vault "
        "and syncs as before. The bucket and every object in it are left in place: nothing is deleted. If syncing stopped "
        "because the bucket isn't the one the vault knew (vh vault sync bucket), nothing is fetched from it, and files "
        "that only the bucket had are lost: the status names them. Earlier "
        "versions whose bodies only the bucket holds stay in the bucket's history (the status counts them). Refused "
        "while an attach, a layout migration, a key rotation or a salvage runs, while legacy content remains, while "
        "event-driven sync is on or while sync conflicts are open, and for a vault with several buckets: take all but one "
        "away first (vh vault remote remove). If anything fails before the switch, run the command again to resume, or "
        "abort it.";
    cmd->positionals = {vaultPos};
    cmd->required = {Option::Single("confirm", "The vault's name, confirming that it stops using its bucket",
                                    "confirm", "name")
                         .withGen("name", contract::gen::ref("vault", {"name"}))};
    cmd->optional = {owner};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {
        {"vh vault remote detach finance --confirm finance",
         "Make vault 'finance' a local vault again, keeping a full local copy; its bucket is left as it is."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> remote_access(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"access"};
    cmd->effect = CommandEffect::Write;
    cmd->description =
        "Set what an S3 or R2 vault may still do with its bucket. read-only: files are read and fetched as before, but "
        "nothing is uploaded, deleted or published to the bucket; the vault's sync passes are skipped (recorded as "
        "\"skipped: remote read-only\") and changes made here wait, to go up on the first pass once access is full "
        "again; a key rotation waits too. none: no request goes to the bucket at all; files with a copy on this "
        "server keep working, files without one fail as unavailable. full lifts either. vh vault remote status and "
        "vh status show the vault's access and why. A vault with several buckets needs --remote or --all, and reads what "
        "one bucket may not serve from another.";
    cmd->positionals = {vaultPos};
    cmd->required = {Option::Single("access_mode", "full, read-only or none", "set", "mode")
                         .withGen("mode", contract::gen::oneOf({"full", "read-only", "none"}))};
    cmd->optional = {owner, Optional::Single("access_reason", "Why (shown in the status and the audit trail)", "reason",
                                           "text"), remoteOpt};
    cmd->optional_flags = {jsonFlag, Flag::Alias("all_remotes", "Every bucket of the vault, instead of --remote", "all")};
    cmd->examples = {
        {"vh vault remote access finance --set read-only --reason \"provider maintenance\"",
         "Stop every write to the bucket of vault 'finance' until access is set back to full."},
        {"vh vault remote access finance --set full", "Lift the restriction; the next sync pass uploads what waited."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> remote_status(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"status"};
    cmd->effect = CommandEffect::Read;
    cmd->description =
        "Show where attaching a remote to a vault stands: the state (preparing, uploading, catching_up, verifying, "
        "cutover, done, failed or aborted), the bucket and how its manifest is published, the progress (files and "
        "bytes sent, the rate over the last minute and the time left when known), the cost estimate and what was "
        "actually sent, the last error, and after the switch the result of the vault's first sync pass. A failed "
        "attach left the vault local and untouched. For a detach: its state (preparing, hydrating, verifying, cutover, "
        "done, failed or aborted), the files held and verified locally, those fetched from the bucket, the recovery "
        "envelopes copied into the database, and what stays only in the bucket; the same for taking one of several buckets "
        "away. With several buckets it shows the access of each (vh vault remote list says how full each is).";
    cmd->positionals = {vaultOrAll};
    cmd->optional = {owner, remoteOpt};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {
        {"vh vault remote status finance", "Where the attach of vault 'finance' stands."},
        {"vh vault remote status all --json", "Every vault with an attach, as JSON."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> remote_abort(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"abort"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description =
        "Abort attaching a remote to a vault, detaching it or taking one of its buckets away, before the vault has switched. "
        "An attach's abort "
        "deletes everything the attach uploaded (file objects, recovery envelopes, the manifest) from the bucket, each "
        "object by the version the attach recorded, and releases the bucket for other use. Nothing the attach did not "
        "write is deleted, and the vault itself was never changed. A delete the provider refuses is retried and stays "
        "listed in the status until it succeeds. A detach's or a removal's abort leaves the vault its bucket; the local "
        "copies it fetched stay. Not possible once the vault has switched over.";
    cmd->positionals = {vaultPos};
    cmd->required = {Option::Single("confirm", "The vault's name, confirming the abort", "confirm", "name")
                         .withGen("name", contract::gen::ref("vault", {"name"}))};
    cmd->optional = {owner};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {
        {"vh vault remote abort finance --confirm finance", "Abort the attach of vault 'finance' and empty its bucket."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> remote_add(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"add"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description =
        "Give a vault that already has a bucket another one, for example Backblaze B2 beside AWS, so that every file is "
        "kept in both. Only an operator starts it. Without --yes nothing is changed: it checks the vault and the bucket "
        "and shows how many files and bytes would be uploaded from this server's disk, how many must first be "
        "downloaded from a bucket the vault has (which that provider bills), what is archived and has to be restored "
        "first, and the list prices. With --yes the bucket is probed (vh vault storage probe describes it) and the "
        "vault's ordinary sync passes fill it in the background; it counts as filling until every file is there and was "
        "checked, then as active. The vault stays in use, and files changed meanwhile go to every bucket. The vault must "
        "encrypt under opaque names, sync alone (no replicas, no event-driven sync, no read grants) and have no key "
        "rotation, migration or open conflict; The bucket must be "
        "empty and used by no vault. No storage tier is set unless you name one. A vault with several buckets can't yet "
        "rotate its key or use event-driven sync; at most four buckets. vh vault remote remove undoes it.";
    cmd->positionals = {vaultPos};
    cmd->required = {Option::OneToMany("s3_api_key", "Name or ID of the API key that reaches the bucket", "api-key",
                                       {"name", "id"})
                         .withGen("name", contract::gen::ref("api_key", {"name"}))
                         .withGen("id", contract::gen::ref("api_key", {"id"})),
                     Option::Single("s3_bucket", "The empty bucket to add", "bucket", "name")
                         .withGen("name", contract::gen::pattern("vh-test-{a}{a}{a}{9}{9}"))};
    cmd->optional = {owner,
                     Optional::Single("remote_name", "What to call it in later commands: lowercase letters, digits, - and _ "
                                                     "(default: from the provider, for example b2)", "name", "name"),
                     s3StorageTierOpt};
    cmd->optional_flags = {jsonFlag, Flag::Alias("yes", "Start; without it the command only reports", "yes")};
    cmd->examples = {
        {"vh vault remote add finance --api-key b2-main --bucket finance-b2",
         "Show what keeping vault 'finance' in the empty bucket 'finance-b2' too would send and cost."},
        {"vh vault remote add finance --api-key b2-main --bucket finance-b2 --name b2 --yes",
         "Do it, and call the bucket 'b2'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> remote_list(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description =
        "Show a vault's buckets: the name, provider, bucket, storage tier and state (filling, active or paused) of each, in "
        "which order it is read, and with several how many files it holds, what is still to be sent and why something "
        "waits. It sends no request to any bucket.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {
        {"vh vault remote list finance", "The buckets of vault 'finance' and how full each is."},
        {"vh vault remote list 42 --json", "The same for the vault with ID 42, as JSON."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> remote_set(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"set"};
    cmd->effect = CommandEffect::Write;
    cmd->description =
        "Change the settings of one of a vault's buckets. --read-rank: files not on this server are read from the bucket "
        "with the lowest rank; without ranks (auto) from the one whose provider charges least. --pause: no request goes to "
        "the bucket; its uploads and deletes wait, the trash keeps what it could not delete there, files are read from the "
        "other buckets, and vh status reports it. --resume: it catches up. --tier: the storage tier of what is uploaded "
        "from now on; default is the provider's own.";
    cmd->positionals = {vaultPos, Positional::Alias("remote", "The remote's name or ID, or the bucket's name", "remote",
                                                    contract::gen::ref("vault.remote", {"name"}))};
    cmd->optional = {owner,
                     Optional::Single("read_rank", "0 to 1000, the lowest is read first; auto: by price", "read-rank",
                                      "rank"),
                     Optional::Single("remote_tier", "Storage tier for new uploads to this bucket; default clears it", "tier",
                                      "tier")};
    cmd->optional_flags = {jsonFlag, Flag::Alias("pause", "Send no request to the bucket until it is resumed", "pause"),
                           Flag::Alias("resume", "Use a paused bucket again", "resume")};
    cmd->examples = {
        {"vh vault remote set finance b2 --read-rank 0", "Read files of vault 'finance' from its bucket 'b2' first."},
        {"vh vault remote set finance b2 --pause", "Stop using that bucket for now."},
        {"vh vault remote set finance b2 --resume", "Use it again; it catches up on what waited."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> remote_remove(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"remove"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description =
        "Take one of a vault's several buckets away. The bucket is left as it is, with everything in it: nothing is written "
        "or deleted there, and only this server forgets it. Without --confirm nothing is changed: it shows what the bucket "
        "holds that no other copy has, and what is in the way. With --confirm the bucket's sync passes stop, files that no "
        "other bucket has yet are checked on this server's disk, and then the bucket is gone from the vault, in the "
        "background. It works for a bucket that is still filling, paused or restricted, so an add can always be undone. "
        "Refused while a file, a file in the trash or an earlier version has its only copy in that bucket: wait until the "
        "other buckets have it, or use --fetch-first to download such files to this server's disk first, which is checked "
        "against the price budget. Refused also while files that are not on this server's disk would be left only in "
        "archived copies, which can't be opened without a restore: --archived-ok accepts that. The last bucket is not "
        "removed but detached (vh vault remote detach). If anything fails the vault keeps the bucket: run the command again "
        "to resume, or abort it. Make recovery kits again afterwards: a kit names the manifest of the vault's first bucket.";
    cmd->positionals = {vaultPos, Positional::Alias("remote", "The remote's name or ID, or the bucket's name", "remote",
                                                    contract::gen::ref("vault.remote", {"name"}))};
    cmd->optional = {owner,
                     Optional::Single("confirm", "The vault's name, confirming that it stops using the bucket; without it the "
                                                 "command only reports", "confirm", "name")
                         .withGen("name", contract::gen::ref("vault", {"name"}))};
    cmd->optional_flags = {jsonFlag,
                           Flag::Alias("fetch_first", "Download the files only this bucket has to this server's disk first",
                                       "fetch-first"),
                           Flag::Alias("archived_ok", "Accept that some files are left only in archived copies", "archived-ok")};
    cmd->examples = {
        {"vh vault remote remove finance b2", "Show what taking the bucket 'b2' away from vault 'finance' would mean."},
        {"vh vault remote remove finance b2 --confirm finance", "Do it; the bucket keeps everything in it."},
        {"vh vault remote remove finance aws --fetch-first --confirm finance",
         "Bring what only 'aws' has to this server's disk first, then stop using that bucket."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> remote_catch_up(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"catch-up"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description =
        "After this server was restored from an older backup: take in what an encrypted vault's bucket gained since. When "
        "this server can prove that it published that state itself, it does so on its own. This command is for the rest: "
        "until someone decides nothing is written to the bucket; files still open, and local changes wait. all asks about "
        "every vault of the server at once, and one answer (--confirm all) is enough. Without --confirm nothing is changed: "
        "it asks the bucket, and shows how many files would come in, be replaced, or go to the trash here because they were deleted after the backup was made. With "
        "--confirm the next sync, which starts at once, takes exactly that state in. What was changed here since the restore "
        "is kept and uploaded; a file changed on both sides waits as a conflict (vh sync resolve). If another server is "
        "running with a copy of this server's database, the two look the same at first; once the bucket changes while this "
        "server only watches, it says so and refuses, until the other one is switched off and --other-server-off says it.";
    cmd->positionals = {vaultOrAll};
    cmd->optional = {owner, remoteOpt,
                     Optional::Single("confirm", "The vault's name (or all), confirming that the bucket's state is taken in; "
                                                 "without it the command only reports", "confirm", "name")
                         .withGen("name", contract::gen::ref("vault", {"name"}))};
    cmd->optional_flags = {jsonFlag,
                           Flag::Alias("other_server_off", "The other server that wrote to the bucket is switched off",
                                       "other-server-off")};
    cmd->examples = {
        {"vh vault remote catch-up all", "Show what every bucket holds that this restored server doesn't know."},
        {"vh vault remote catch-up all --confirm all", "Take it all in and go on syncing."},
        {"vh vault remote catch-up finance", "The same for the bucket of vault 'finance' alone."},
        {"vh vault remote catch-up finance --confirm finance", "Take it in and go on syncing."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> vault_remote(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"remote"};
    cmd->description = "Attach a bucket to an existing local vault, or detach it again; add further buckets to a vault that "
                       "has one, list them, change their settings and take them away; go on with a bucket that is newer than a "
                       "restored server.";
    cmd->examples = {{"vh vault remote status all", "Every vault with an attach or detach."},
                     {"vh vault remote list finance", "The buckets of vault 'finance'."}};
    cmd->subcommands = {remote_attach(cmd->weak_from_this()), remote_detach(cmd->weak_from_this()),
                        remote_add(cmd->weak_from_this()), remote_list(cmd->weak_from_this()),
                        remote_set(cmd->weak_from_this()), remote_remove(cmd->weak_from_this()),
                        remote_access(cmd->weak_from_this()), remote_status(cmd->weak_from_this()),
                        remote_abort(cmd->weak_from_this()), remote_catch_up(cmd->weak_from_this())};
    return cmd;
}

static std::shared_ptr<CommandUsage> migrate_layout(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"migrate-layout"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description =
        "Move an encrypting S3 or R2 vault from path-named objects (path_v0) to opaque objects (opaque_v1), whose keys, "
        "requests and metadata name no file. Only an operator starts it; nothing migrates on upgrade. It inventories "
        "the bucket (every object, provider version and delete marker), shows the cost and checks the price budget "
        "(--accept-unpriced when it can't be priced), then re-seals every version, the pending upstream backlog and "
        "each file's current content as VHF1 under the same key version, verifies each one by decryption and proves "
        "the provider holds it, and cuts the vault over. The vault's sync waits meanwhile; files stay readable and "
        "writable. If anything fails before the cutover the vault stays path_v0 and nothing is deleted; run it again to "
        "resume. The old path-named objects stay untouched for vaults.layout_migration.cleanup_wait_days (default 7): "
        "--cleanup lists what would be deleted, and --cleanup --confirm <vault name> deletes exactly those versions by "
        "version id afterwards (never a version under Object Lock retention or a legal hold, never on a protected "
        "bucket). --status shows the state, the estimate and every version that stays, with its reason.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner,
                     Optional::ManyToOne("confirm", "With --cleanup: the vault's name, confirming the deletion of the "
                                                    "legacy objects the dry run lists",
                                         {"confirm"}, "name")};
    cmd->optional_flags = {jsonFlag,
                           Flag::Alias("status", "Show the migration's state; change nothing", "status"),
                           Flag::Alias("cleanup",
                                       "After the waiting period: list the legacy objects that would be deleted (with "
                                       "--confirm: delete them)",
                                       "cleanup"),
                           Flag::Alias("accept_unpriced", "Start even when the cost can't be priced", "accept-unpriced")};
    cmd->examples = {
        {"vh vault migrate-layout finance --status", "Where the migration of vault 'finance' stands."},
        {"vh vault migrate-layout finance", "Start it (or resume it after a failure)."},
        {"vh vault migrate-layout finance --cleanup", "After the waiting period: what the cleanup would delete."},
        {"vh vault migrate-layout finance --cleanup --confirm finance", "Delete those legacy versions."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_info(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"info", "show", "get"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Display the current synchronization settings for a specific vault, and what is recorded of its "
                       "bucket (of each, with several).";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->examples = {
        {"vh vault sync info 42", "Show sync configuration for the vault with ID 42."},
        {"vh vault sync info myvault --owner alice",
         "Show sync configuration for the vault named 'myvault' owned by 'alice'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_runs(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"runs", "history"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "The sync runs recorded for a vault, the newest first: when each started, how long it took, how it ended, what "
                       "it did, and what went wrong. Needs vault ownership or the admin vault View/ViewStats permission on the vault.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner,
                     Optional::Single("since", "Started from this time on: a time ago (30m, 24h, 7d), YYYY-MM-DD or \"YYYY-MM-DD "
                                      "HH:MM\" (UTC), or Unix seconds", "since", "time")
                         .withGen("time", contract::gen::pattern("24h")),
                     Optional::Single("until", "Started before this time, written the same way", "until", "time")
                         .withGen("time", contract::gen::pattern("1h")),
                     Optional::Single("limit", "How many runs (1..500)", "limit", "n", "100")
                         .withGen("n", contract::gen::pattern("20")),
                     Optional::Single("before", "Only runs older than the one with this ID, for the next page", "before", "id")
                         .withGen("id", contract::gen::pattern("1000000"))};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {
        {"vh vault sync runs 42", "The last 100 runs of vault 42."},
        {"vh vault sync runs 42 --since 24h --json", "Those of the last day, as JSON."},
        {"vh vault sync runs 42 --limit 500 --before 81234", "The 500 before run 81234."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_set(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"set", "update", "modify", "edit"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Set or update synchronization settings for a specific vault.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner, intervalOpt};
    cmd->groups = {
        {"Local Vault Options", {
             localConflictChangeOpt
         }},
        {"S3 Vault Options", {
             syncStrategyOpt,
             s3ConflictOpt,
             listEveryOpt,
             s3BudgetPresetOpt,
             maxRemoteIndexAgeOpt,
             s3BudgetListOpt,
             s3BudgetHeadOpt,
             s3BudgetGetOpt,
             s3BudgetPutOpt,
             s3BudgetCopyOpt,
             s3BudgetDeleteOpt,
             s3BudgetDownloadBytesOpt
         }}
    };
    cmd->examples = {
        {"vh vault sync set 42 --sync-strategy mirror --on-sync-conflict keep_remote",
         "Set sync configuration for the vault with ID 42."},
        {"vh vault sync set myvault --sync-strategy cache --s3-budget-get 10 --owner alice",
         "Set sync configuration and a GET request budget for the vault named 'myvault' owned by 'alice'."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_reconcile(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"reconcile"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Refresh the remote S3 object index using an explicit ListObjectsV2 reconciliation pass.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner, remoteOpt};
    cmd->optional_flags = {allowListScanFlag};
    cmd->examples = {
        {"vh vault sync reconcile 42",
         "Rebuild the remote object index for S3 vault 42. This can issue roughly one S3 LIST request per 1,000 objects."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_hybrid(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"hybrid"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Make an S3 vault hybrid: each file and folder at its top is then stored on disk or in the cloud as a whole "
                       "(vh fs store). Without --yes it shows how each would be stored and what ends: settings for folders below "
                       "the top, the limit for this server's disk. The change moves no file: what has none "
                       "of its files on this server is stored in the cloud, anything else on disk. It needs upstream encryption "
                       "and a bucket that no other server writes to. vh vault sync set --sync-strategy leaves it again: to mirror "
                       "once every file is on this server's disk.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->optional_flags = {
        Flag::Alias("yes", "Go ahead; without it the command only reports", "yes"),
        Flag::Alias("archived_ok", "Go ahead though the bucket archives files that would be stored there only, so that opening one "
                                   "takes a paid restore that lasts hours", "archived-ok"),
        jsonFlag};
    cmd->examples = {
        {"vh vault sync hybrid 42", "Show what would change if vault 42 became hybrid."},
        {"vh vault sync hybrid 42 --yes", "Make vault 42 hybrid."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_bucket(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"bucket"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Show how a vault and its bucket get on: when the bucket was last listed, what was changed there by hand and "
                       "taken over or put back, which files wait, and which objects are not taken over and why. When a bucket turns "
                       "out not to be the one the vault knew, syncing stops and nothing is removed here: --upload-again takes the "
                       "bucket for a new one and sends every file.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->optional_flags = {Flag::WithAliases("upload_again", "Upload every file to the bucket again, once syncing with it stopped",
                                             {"upload-again"}), jsonFlag};
    cmd->examples = {
        {"vh vault sync bucket 42", "Show how vault 42 and its bucket get on."},
        {"vh vault sync bucket 42 --upload-again", "Take the bucket of vault 42 for a new one, and upload everything."}
    };
    return cmd;
}

static const Positional outsideEventPos = Positional::Alias("event", "The event's id (vh vault sync outside list)", "event",
                                                           contract::gen::ref("sync.outside", {"id"}));
static const Positional outsideFilePos = Positional::Alias(
    "file", "Only this file of it, by its id (vh vault sync outside show). Several are separated by spaces", "file",
    contract::gen::ref("sync.outside.file", {"id"}));

static std::shared_ptr<CommandUsage> sync_outside_list(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "What was changed in a vault's bucket, or in any, without Vaulthalla and waits for a decision: how many files, what "
                       "this server kept of them, and until when.";
    cmd->positionals = {Positional::Alias("vault", "ID or name of a vault; leave it out for all", "vault",
                                          contract::gen::ref("vault", {"name", "id"}))};
    cmd->optional = {owner};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh vault sync outside list", "What waits for a decision, in every vault."},
                     {"vh vault sync outside list 42 --json", "Of vault 42, as JSON."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_outside_show(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"show", "files"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "The files of one event: both versions with their size and date, which one the file has, and whether this "
                       "server still has the other one.";
    cmd->positionals = {outsideEventPos};
    cmd->optional = {Optional::Single("offset", "Go on after this many files", "offset", "count")
                         .withGen("count", contract::gen::intRange(0, 100000))};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh vault sync outside show 7", "The files of event 7."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_outside_keep(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"keep"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Keep an event's files as they are now. The versions this server kept of them go to the trash.";
    cmd->positionals = {outsideEventPos, outsideFilePos};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh vault sync outside keep 7", "Keep everything of event 7 as it is."},
                     {"vh vault sync outside keep 7 31 32", "Only two of its files."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_outside_mine(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"mine", "bring-back"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Bring back the last versions made through Vaulthalla. They are uploaded to the bucket again, and what the files "
                       "hold now goes to the trash. For all of an event, files that were saved here again since are left out. Asks "
                       "first, with the provider's price, when it is 1 GB or 1000 files and more. Exit status 1 when a file could "
                       "not be brought back.";
    cmd->positionals = {outsideEventPos, outsideFilePos};
    cmd->optional_flags = {Flag::Alias("yes", "Don't ask: confirm the upload (for scripts)", "yes"), jsonFlag};
    cmd->examples = {{"vh vault sync outside mine 7", "Bring back everything of event 7."},
                     {"vh vault sync outside mine 7 31", "Only one of its files."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_outside_theirs(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"theirs"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Take the bucket's version of files that were changed on both sides, where this server's version was the later one "
                       "and won. What the files hold now goes to the trash.";
    cmd->positionals = {outsideEventPos, outsideFilePos};
    cmd->optional_flags = {Flag::Alias("yes", "Don't ask: confirm the upload (for scripts)", "yes"), jsonFlag};
    cmd->examples = {{"vh vault sync outside theirs 7 33", "Take the bucket's version of one file."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_outside_hold(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"hold"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Keep the versions of an event that is larger than this server's limit for them until somebody decides, instead "
                       "of 24 hours. They still go when the room is needed.";
    cmd->positionals = {outsideEventPos};
    cmd->examples = {{"vh vault sync outside hold 7", "Keep what event 7 replaced until somebody decides."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_outside(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"outside"};
    cmd->description = "What was changed in a bucket without Vaulthalla. A vault whose conflict policy is auto and that keeps no "
                       "versions follows such a change and keeps the previous versions, until you decide which ones stay or the room "
                       "is needed (vaults.smart_versioning in config.yaml).";
    cmd->examples = {{"vh vault sync outside", "What waits for a decision."},
                     {"vh vault sync outside show 7", "The files of event 7."},
                     {"vh vault sync outside keep 7", "Keep the changes."},
                     {"vh vault sync outside mine 7", "Bring your versions back."}};
    cmd->subcommands = {sync_outside_list(cmd->weak_from_this()), sync_outside_show(cmd->weak_from_this()),
                        sync_outside_keep(cmd->weak_from_this()), sync_outside_mine(cmd->weak_from_this()),
                        sync_outside_theirs(cmd->weak_from_this()), sync_outside_hold(cmd->weak_from_this())};
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_dry_run(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"dry-run", "dryrun", "plan"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Estimate S3 request and byte pressure for the next sync plan without executing file changes using the local remote index. With several buckets: one plan each, or that of --remote.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner, remoteOpt};
    cmd->optional_flags = {refreshIndexFlag, refreshPricingFlag, noPricingFlag};
    cmd->examples = {
        {"vh vault sync dry-run 42",
         "Estimate S3 request counts, upload bytes, and body-download bytes for S3 vault 42 using the local remote index."},
        {"vh vault sync dry-run 42 --refresh-index",
         "Refresh the remote index manifest before planning; this may issue S3 HEAD/GET requests and requires sync trigger permission."},
        {"vh vault sync dry-run 42 --refresh-pricing",
         "Ask for a price catalog fetch in the background, and show the estimate from the catalog already cached."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_inventory(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"inventory", "import-inventory", "inventory-import"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Import a local S3 Inventory CSV into the remote object index without downloading object bodies.";
    cmd->positionals = {vaultPos};
    cmd->required = {inventoryFileOpt};
    cmd->optional = {owner, remoteOpt, inventorySchemaOpt};
    cmd->optional_flags = {inventoryHeaderFlag};
    cmd->examples = {
        {"vh vault sync inventory 42 --file inventory.csv",
         "Replace the remote object index for S3 vault 42 using a local S3 Inventory CSV."},
        {"vh vault sync inventory 42 --file inventory.csv --schema bucket,key,size,last_modified_date,etag,storage_class",
         "Import an inventory CSV that has no header row."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> sync_events(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"events", "ingest-events", "event"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Feed saved S3 Event Notifications JSON (or an SQS message dump) through the event pipeline: "
                       "stored in the durable inbox, applied to the remote object index, then synced by a pass scoped "
                       "to the affected keys.";
    cmd->positionals = {vaultPos};
    cmd->required = {eventFileOpt};
    cmd->optional = {owner};
    cmd->examples = {
        {"vh vault sync events 42 --file s3-events.json",
         "Apply ObjectCreated and ObjectRemoved notifications to S3 vault 42 and sync just those keys."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> sync(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"sync", "s"};
    cmd->description = "Manage vault synchronization settings and operations. vh vault sync <vault> syncs every bucket of the "
                       "vault, or only that of --remote.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner, remoteOpt};
    cmd->examples = {
        {"vh vault sync 42", "Manually trigger a sync for the vault with ID 42."},
        {"vh vault sync myvault --owner alice", "Manually trigger a sync for the vault named 'myvault' owned by 'alice'."},
        {"vh vault sync info 42", "Show sync configuration for the vault with ID 42."},
        {"vh vault sync runs 42", "Show the last runs, how they ended and what went wrong."},
        {"vh vault sync dry-run 42", "Estimate the S3 request and byte pressure of the next sync using the local remote index."},
        {"vh vault sync reconcile 42", "Rebuild the S3 remote object index with an explicit LIST pass."},
        {"vh vault sync inventory 42 --file inventory.csv", "Import a local S3 Inventory CSV into the remote index."},
        {"vh vault sync events 42 --file s3-events.json", "Ingest S3 event notifications into the remote index."},
        {"vh vault sync hybrid 42", "Show what would change if vault 42 became hybrid."},
        {"vh vault sync bucket 42", "Show what isn't the same in the bucket, and why."},
        {"vh vault sync set 42 --sync-strategy mirror --on-sync-conflict keep_remote",
         "Set sync configuration for the vault with ID 42."},
        {"vh vault sync update 42 --sync-strategy cache", "Update the sync strategy for the vault with ID 42."}
    };
    cmd->subcommands = {
        sync_info(cmd->weak_from_this()),
        sync_runs(cmd->weak_from_this()),
        sync_dry_run(cmd->weak_from_this()),
        sync_reconcile(cmd->weak_from_this()),
        sync_hybrid(cmd->weak_from_this()),
        sync_bucket(cmd->weak_from_this()),
        sync_outside(cmd->weak_from_this()),
        sync_inventory(cmd->weak_from_this()),
        sync_events(cmd->weak_from_this()),
        sync_set(cmd->weak_from_this())
    };
    return cmd;
}

// ---- vault read grants (ops/ReadGrants.hpp; migration 155) --------------------------------------------------------

static const Positional readGrantPos = Positional::Alias("grant", "The read grant's id (vh vault read-grant list)", "grant",
                                                         contract::gen::ref("vault.read_grant", {"grant_id"}));
static const Positional readGrantRecipientPos = Positional::Alias(
    "fingerprint", "The recipient key's full 40-hex fingerprint", "fingerprint",
    contract::gen::ref("vault.read_grant.recipient", {"fingerprint"}));

static std::shared_ptr<CommandUsage> read_grant_issue(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"issue", "create"};
    cmd->effect = CommandEffect::Write;
    cmd->description =
        "Issue a read grant for a vault: a new S3 gateway credential that can only read this vault, and (for a vault "
        "with an upstream bucket whose objects are stored readable) a new read-only provider key restricted to that "
        "bucket (Backblaze B2: listBuckets, listFiles, readFiles), minted with the API key the vault already uses. "
        "Both, with everything a client needs to use them, are printed as one OpenPGP message encrypted to the pinned "
        "recipient(s), and only that way: no secret is stored, logged or shown in plaintext. Needs the vault "
        "permission vault.sync.action.read_grants and reading the vault yourself; no step-up (only the recipient can "
        "read the result). A local vault, or one that encrypts its objects upstream, gets a grant only with "
        "--gateway-only. At most vaults.read_grants.max_per_vault grants per vault that are not revoked (default 4).";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner,
                     Optional::ManyToOne("recipient", "A pinned recipient's fingerprint (vh vault read-grant recipient "
                                         "list); give it twice to encrypt to two recipients",
                                         {"recipient"}, "fingerprint")
                         .withGen("fingerprint", contract::gen::ref("vault.read_grant.recipient", {"fingerprint"}))};
    cmd->optional_flags = {jsonFlag,
                           Flag::Alias("gateway_only", "Issue the S3 gateway half alone (a local vault, or one that "
                                       "encrypts its objects upstream)", "gateway-only")};
    cmd->examples = {
        {"vh vault read-grant issue finance --recipient A6A1752984DFB0DB38DD235D2096C49D7A8F000A --json",
         "Issue a read grant for vault 'finance', encrypted to the pinned recipient; the JSON carries the grant id and "
         "the armored message."},
        {"vh vault read-grant issue 12 --recipient A6A1752984DFB0DB38DD235D2096C49D7A8F000A "
         "--recipient 0123456789ABCDEF0123456789ABCDEF01234567",
         "Encrypt the grant to two pinned recipients (the orchestrator and the client's own key)."},
        {"vh vault read-grant issue photos --recipient A6A1752984DFB0DB38DD235D2096C49D7A8F000A --gateway-only",
         "A local vault: only the S3 gateway half."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> read_grant_list(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "List read grants: of one vault, or of every vault where you hold vault.sync.action.read_grants. "
                       "Ids only (the gateway credential, the upstream key), never a secret. Revoked grants with --all.";
    cmd->optional = {owner,
                     Optional::ManyToOne("vault", "Only this vault's grants (name or ID)", {"vault"}, "vault")
                         .withGen("vault", contract::gen::ref("vault", {"id", "name"}))};
    cmd->optional_flags = {jsonFlag, Flag::Alias("all", "Include revoked grants", "all")};
    cmd->examples = {{"vh vault read-grant list --vault finance", "Read grants of vault 'finance'."},
                     {"vh vault read-grant list --json", "Every read grant you manage, as JSON."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> read_grant_show(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"show", "info"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Show one read grant. --ciphertext prints the OpenPGP message it was issued as again (still "
                       "readable only by its recipients), e.g. when the issuing call's answer was lost.";
    cmd->positionals = {readGrantPos};
    cmd->optional_flags = {jsonFlag, Flag::Alias("ciphertext", "Print the armored OpenPGP message", "ciphertext")};
    cmd->examples = {{"vh vault read-grant show 79y1x7s0pkawdszr14d2pf2dbr --ciphertext",
                      "The grant's OpenPGP message again."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> read_grant_revoke(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"revoke", "remove", "rm"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Revoke a read grant: deletes its S3 gateway credential and its upstream key (Backblaze B2 "
                       "b2_delete_key). If the provider refuses or fails, the grant stays 'revocation_incomplete', the "
                       "command fails, and running it again retries.";
    cmd->positionals = {readGrantPos};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh vault read-grant revoke 79y1x7s0pkawdszr14d2pf2dbr", "Revoke that read grant."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> read_grant_recipient_list(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "List the pinned read-grant recipients (OpenPGP public keys, by fingerprint). Removed ones with "
                       "--all.";
    cmd->optional_flags = {jsonFlag, Flag::Alias("all", "Include removed recipients", "all")};
    cmd->examples = {{"vh vault read-grant recipient list", "The pinned recipients."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> read_grant_recipient_add(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"add", "pin"};
    cmd->effect = CommandEffect::Write;
    cmd->description =
        "Pin a read-grant recipient: an OpenPGP public key, by its full 40-hex fingerprint. The key comes from a file "
        "or standard input (--key-file, read by vh on your side) or from a keyserver by that fingerprint (--keyserver "
        "https://keys.example.com: /vks/v1/by-fingerprint/<FPR> is fetched); either way it must hash to the "
        "fingerprint you give, or nothing is pinned. A user ID or e-mail address is never enough. Refused for a key "
        "that is revoked, expired or has no valid encryption subkey. Super admins only, with a step-up of family "
        "secrets (the host CLI is exempt); agents are refused.";
    cmd->optional = {Optional::ManyToOne("fingerprint", "The key's full 40-hex fingerprint", {"fingerprint"}, "fingerprint")
                         .withGen("fingerprint", contract::gen::constant("A6A1752984DFB0DB38DD235D2096C49D7A8F000A")),
                     Optional::ManyToOne("key_file", "The armored public key (- for standard input)", {"key-file"},
                                         "path")
                         .withGen("path", contract::gen::constant("recipient.asc")),
                     Optional::ManyToOne("keyserver", "Fetch the key from this keyserver by its fingerprint (https)",
                                         {"keyserver"}, "url")
                         .withGen("url", contract::gen::constant("https://keys.valkyrianlabs.com")),
                     Optional::ManyToOne("label", "A name you recognize the key by", {"label"}, "label")
                         .withGen("label", contract::gen::constant("Sentinel"))};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {
        {"vh vault read-grant recipient add --fingerprint A6A1752984DFB0DB38DD235D2096C49D7A8F000A --keyserver "
         "https://keys.valkyrianlabs.com --label Sentinel",
         "Pin Sentinel's key, fetched from the keyserver by its fingerprint."},
        {"vh vault read-grant recipient add --fingerprint A6A1752984DFB0DB38DD235D2096C49D7A8F000A --key-file "
         "sentinel.asc --label Sentinel",
         "Pin the key in sentinel.asc (--key-file - reads standard input, e.g. piped from gpg --export --armor)."}
    };
    return cmd;
}

static std::shared_ptr<CommandUsage> read_grant_recipient_remove(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"remove", "rm", "unpin"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Unpin a read-grant recipient: no new grant is encrypted to it. Grants already issued to it are "
                       "not revoked (the command says how many there are). Super admins only, with a step-up of family "
                       "secrets.";
    cmd->positionals = {readGrantRecipientPos};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh vault read-grant recipient remove A6A1752984DFB0DB38DD235D2096C49D7A8F000A",
                      "Stop issuing grants to that key."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> read_grant_recipient(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"recipient", "recipients"};
    cmd->pluralAliasImpliesList = true;
    cmd->description = "The OpenPGP public keys read grants may be encrypted to, pinned by fingerprint.";
    cmd->examples = {{"vh vault read-grant recipient list", "The pinned recipients."}};
    cmd->subcommands = {read_grant_recipient_list(cmd->weak_from_this()), read_grant_recipient_add(cmd->weak_from_this()),
                        read_grant_recipient_remove(cmd->weak_from_this())};
    return cmd;
}

static std::shared_ptr<CommandUsage> read_grant(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"read-grant", "read-grants"};
    cmd->pluralAliasImpliesList = true;
    cmd->description = "Vault read grants: read-only S3 gateway and upstream credentials for a vault, handed to a backup "
                       "orchestrator only as an OpenPGP message encrypted to a pinned recipient.";
    cmd->examples = {{"vh vault read-grant list", "Every read grant you manage."}};
    cmd->subcommands = {read_grant_issue(cmd->weak_from_this()), read_grant_list(cmd->weak_from_this()),
                        read_grant_show(cmd->weak_from_this()), read_grant_revoke(cmd->weak_from_this()),
                        read_grant_recipient(cmd->weak_from_this())};
    return cmd;
}

// design/core/identity-gates.md: a vault's identity check.
static std::shared_ptr<CommandUsage> identity_status(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"status", "info"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Show whether the vault's contents need an identity check (its own setting, or "
                       "auth.identity_check.all_vaults for every vault), and whether the S3 gateway and share links may "
                       "still reach it.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh vault identity status finance", "The identity check of vault 'finance'."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> identity_set(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"set"};
    cmd->effect = CommandEffect::Write;
    cmd->description =
        "Turn the vault's identity check on or off. While it is on, the vault's contents open only to a person who "
        "proved again who they are (a passkey, password and authenticator code, or the paired Mac's approval key) "
        "within auth.identity_check.idle_seconds; agents (MCP, scoped devices) never open it, FUSE hides it, and the "
        "S3 gateway and share links reach it only when allowed. The vault stays listed with its lock state. Turning it "
        "off, or allowing the S3 gateway or share links, needs an identity-checked session in the web console or the "
        "desktop app; the local vh CLI may. The answer lists the gateway credentials and share links a change cuts off.";
    cmd->positionals = {vaultPos};
    cmd->optional = {owner,
                     Optional::ManyToOne("required", "The identity check: on or off", {"required"}, "on|off")
                         .withGen("on|off", contract::gen::oneOf({"on", "off"})),
                     Optional::ManyToOne("allow_s3", "Let the S3 gateway reach the protected vault: on or off",
                                         {"allow-s3"}, "on|off")
                         .withGen("on|off", contract::gen::oneOf({"on", "off"})),
                     Optional::ManyToOne("allow_shares", "Let share links be made for and used on the protected vault: "
                                         "on or off", {"allow-shares"}, "on|off")
                         .withGen("on|off", contract::gen::oneOf({"on", "off"}))};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh vault identity set finance --required on", "Ask for an identity check before vault 'finance' "
                                                                      "opens."},
                     {"vh vault identity set finance --allow-s3 on", "Let the S3 gateway reach it anyway (warned)."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> vault_identity(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"identity"};
    cmd->description = "The vault's identity check: a person proves again who they are before its contents open.";
    cmd->examples = {{"vh vault identity set finance --required on", "Protect vault 'finance'."}};
    cmd->subcommands = {identity_status(cmd->weak_from_this()), identity_set(cmd->weak_from_this())};
    return cmd;
}

// Opaque vaults (#553, epic #552): vaults this server hosts as ciphertext only, for a key owner elsewhere. Their
// read-outs and the dump are all there is; every other command refuses one (exit 77, opaque_vault).
static const auto opaqueVaultPos = Positional::WithAliases(
    "vault", "The opaque vault's number on this server (vh vault opaque list)", {"vault", "id"},
    contract::gen::pattern("{9}"));

static std::shared_ptr<CommandUsage> opaque_list(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "List the opaque vaults this server hosts: each one's display name, storage used, object "
                       "count, key owner and last manifest generation. This server holds no usable keys for them and "
                       "can't read their contents. Super admins, or an admin role with \"Dump opaque vaults\".";
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh vault opaque list", "The opaque vaults hosted here."},
                     {"vh vault opaque list --json", "The same, as JSON (ws vault.opaque.list's rows)."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> opaque_info(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"info", "show", "get"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Show one opaque vault's read-outs: display name, the owner's vault uid, storage used, object "
                       "count (and how many no manifest generation names yet), the key owner's node id and key "
                       "fingerprint, and the last manifest generation with when it arrived (and a closed copy's discard "
                       "date). Super admins, or an admin role with \"Dump opaque vaults\".";
    cmd->positionals = {opaqueVaultPos};
    cmd->optional_flags = {jsonFlag};
    cmd->examples = {{"vh vault opaque info 12", "The read-outs of opaque vault 12."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> opaque_dump(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"dump"};
    cmd->effect = CommandEffect::Read;
    cmd->description =
        "Stream the whole opaque vault as ciphertext to a local file (or - for stdout): one tar archive of every "
        "object, every encrypted manifest generation and an index (vault.json) with their sizes and BLAKE2b-256 "
        "hashes. Nothing is written on the server. Extracted, the archive plus the key owner's keys restores the vault "
        "without this server; held bytes that no longer match their record are included as they are and marked "
        "damaged in the index. Writes from the key owner wait while it runs. Super admins, or an admin role with "
        "\"Dump opaque vaults\" (admin.mirror.dump_opaque), on this server only; never an agent; audited.";
    cmd->positionals = {opaqueVaultPos, Positional::Alias("dest", "The local file to write, or - for stdout", "dest",
                                                          contract::gen::constant("-"))};
    cmd->examples = {{"vh vault opaque dump 12 ./vault-12.tar", "Save opaque vault 12 as ./vault-12.tar."},
                     {"vh vault opaque dump 12 - | ssh backup 'cat > vault-12.tar'",
                      "Stream it straight to another host."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> vault_opaque(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"opaque"};
    cmd->description = "Opaque vaults: vaults this server hosts as ciphertext only, for a key owner elsewhere. It can "
                       "show their read-outs and dump them; every other command refuses one.";
    cmd->examples = {{"vh vault opaque list", "The opaque vaults hosted here."},
                     {"vh vault opaque dump 12 ./vault-12.tar", "Save opaque vault 12 as ciphertext."}};
    cmd->subcommands = {opaque_list(cmd->weak_from_this()), opaque_info(cmd->weak_from_this()),
                        opaque_dump(cmd->weak_from_this())};
    return cmd;
}

static std::shared_ptr<CommandUsage> base(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"vault", "v"};
    cmd->description = "Manage a single vault.";
    cmd->pluralAliasImpliesList = true;

    // ---- build direct children first (we'll mine their subcommands next) ----
    const auto listCmd = list(cmd->weak_from_this());
    const auto createCmd = create(cmd->weak_from_this());
    const auto removeCmd = remove(cmd->weak_from_this());
    const auto restoreCmd = restore(cmd->weak_from_this());
    const auto recoverCmd = recover(cmd->weak_from_this());
    const auto joinCmd = join(cmd->weak_from_this());
    const auto leaveCmd = leave(cmd->weak_from_this());
    const auto replicaCmd = replica(cmd->weak_from_this());
    const auto deletedCmd = deleted(cmd->weak_from_this());
    const auto infoCmd = info(cmd->weak_from_this());
    const auto updateCmd = update(cmd->weak_from_this());

    const auto vroleCmd = vrole(cmd->weak_from_this());
    const auto keyCmd = key(cmd->weak_from_this());
    const auto formatCmd = vault_format(cmd->weak_from_this());
    const auto migrateLayoutCmd = migrate_layout(cmd->weak_from_this());
    const auto storageCmd = vault_storage(cmd->weak_from_this());
    const auto remoteCmd = vault_remote(cmd->weak_from_this());
    const auto syncCmd = sync(cmd->weak_from_this()); // executable (manual sync) + has subcommands
    const auto recoveryCmd = recovery_book::vaultRecovery(cmd->weak_from_this());
    const auto readGrantCmd = read_grant(cmd->weak_from_this());
    const auto identityCmd = vault_identity(cmd->weak_from_this());
    const auto opaqueCmd = vault_opaque(cmd->weak_from_this());

    // ---- helpers to pluck children by alias from a parent we just built ----
    auto findChild = [](const std::shared_ptr<CommandUsage>& parentCmd, std::string_view alias)
        -> std::shared_ptr<CommandUsage> {
        for (const auto& sc : parentCmd->subcommands) {
            if (sc && sc->matches(std::string(alias))) return sc;
        }
        return nullptr;
    };

    // ---- dig into vrole -> (list | override | assign | unassign) ----
    const auto roleListCmd = findChild(vroleCmd, "list");
    const auto roleOverrideCmd = findChild(vroleCmd, "override");
    const auto roleAssignCmd = findChild(vroleCmd, "assign");
    const auto roleUnassignCmd = findChild(vroleCmd, "unassign");

    // and into override -> (add | update | remove | list)
    std::shared_ptr<CommandUsage> ovAddCmd, ovUpdCmd, ovRmCmd, ovListCmd;
    if (roleOverrideCmd) {
        ovAddCmd = findChild(roleOverrideCmd, "add");
        ovUpdCmd = findChild(roleOverrideCmd, "update");
        ovRmCmd = findChild(roleOverrideCmd, "remove");
        ovListCmd = findChild(roleOverrideCmd, "list");
    }

    // ---- dig into key -> (export | rotate) ----
    const auto keyExportCmd = findChild(keyCmd, "export");
    const auto keyRotateCmd = findChild(keyCmd, "rotate");

    // ---- dig into sync -> (info | set) ----
    const auto syncInfoCmd = findChild(syncCmd, "info");
    const auto syncSetCmd = findChild(syncCmd, "set");

    // -- Define reusable TestCommandUsage handles
    const auto t_create = TestCommandUsage::Single(createCmd);
    const auto t_create_many = TestCommandUsage::Multiple(createCmd);
    const auto t_remove = TestCommandUsage::Single(removeCmd);
    const auto t_remove0 = TestCommandUsage::Multiple(removeCmd, 0, 0);

    const auto t_info = TestCommandUsage::Single(infoCmd);
    const auto t_update = TestCommandUsage::Single(updateCmd);

    const auto t_sync = TestCommandUsage::Single(syncCmd);
    const auto t_sync_info = TestCommandUsage::Single(syncInfoCmd);
    const auto t_sync_set = TestCommandUsage::Single(syncSetCmd);

    const auto t_key_export = TestCommandUsage::Single(keyExportCmd);
    const auto t_key_rotate = TestCommandUsage::Single(keyRotateCmd);

    const auto t_role_list = TestCommandUsage::Single(roleListCmd);
    const auto t_role_assign = TestCommandUsage::Single(roleAssignCmd);
    const auto t_role_assign_m = TestCommandUsage::Multiple(roleAssignCmd);
    const auto t_role_unassign = TestCommandUsage::Single(roleUnassignCmd);
    const auto t_role_unassign_m = TestCommandUsage::Multiple(roleUnassignCmd);

    const auto t_ov_add = TestCommandUsage::Single(ovAddCmd);
    const auto t_ov_add_m = TestCommandUsage::Multiple(ovAddCmd);
    const auto t_ov_upd = TestCommandUsage::Single(ovUpdCmd);
    const auto t_ov_rm = TestCommandUsage::Single(ovRmCmd);
    const auto t_ov_rm_m = TestCommandUsage::Multiple(ovRmCmd);
    const auto t_ov_list = TestCommandUsage::Single(ovListCmd);

    // -- Assign lifecycle tests
    listCmd->test_usage.setup = {t_create_many};
    listCmd->test_usage.teardown = {t_remove0};

    createCmd->test_usage.lifecycle = {
        t_info, t_update, t_sync_set, t_sync_info, t_key_export
    };
    createCmd->test_usage.teardown = {t_remove};

    removeCmd->test_usage.setup = {t_create};

    infoCmd->test_usage.setup = {t_create};
    infoCmd->test_usage.teardown = {t_remove};

    updateCmd->test_usage.setup = {t_create};
    updateCmd->test_usage.teardown = {t_remove};

    syncCmd->test_usage.setup = {t_create};
    syncCmd->test_usage.teardown = {t_remove};

    syncInfoCmd->test_usage.setup = {t_create};
    syncInfoCmd->test_usage.teardown = {t_remove};

    syncSetCmd->test_usage.setup = {t_create};
    syncSetCmd->test_usage.teardown = {t_remove};

    keyExportCmd->test_usage.setup = {t_create};
    keyExportCmd->test_usage.teardown = {t_remove};

    keyRotateCmd->test_usage.setup = {t_create};
    keyRotateCmd->test_usage.lifecycle = {t_key_export};
    keyRotateCmd->test_usage.teardown = {t_remove};

    roleAssignCmd->test_usage.setup = {t_create};
    roleAssignCmd->test_usage.lifecycle = {t_role_list};
    roleAssignCmd->test_usage.teardown = {t_role_unassign};

    roleUnassignCmd->test_usage.setup = {t_create, t_role_assign};
    roleUnassignCmd->test_usage.teardown = {t_remove};

    roleListCmd->test_usage.setup = {t_create, t_role_assign_m};
    roleListCmd->test_usage.teardown = {t_role_unassign_m, t_remove};

    ovAddCmd->test_usage.setup = {t_create, t_role_assign};
    ovAddCmd->test_usage.lifecycle = {t_ov_list};
    ovAddCmd->test_usage.teardown = {t_ov_rm, t_role_unassign, t_remove};

    ovUpdCmd->test_usage.setup = {t_create, t_role_assign, t_ov_add};
    ovUpdCmd->test_usage.lifecycle = {t_ov_list};
    ovUpdCmd->test_usage.teardown = {t_ov_rm, t_role_unassign, t_remove};

    ovRmCmd->test_usage.setup = {t_create, t_role_assign, t_ov_add};
    ovRmCmd->test_usage.teardown = {t_role_unassign, t_remove};

    ovListCmd->test_usage.setup = {t_create, t_role_assign, t_ov_add_m};
    ovListCmd->test_usage.teardown = {t_ov_rm_m, t_role_unassign, t_remove};

    // ---- examples (unchanged) ----
    cmd->examples = {
        {"vh vault create myvault --local --desc \"My Local Vault\" --quota 10GB",
         "Create a local vault with a 10 GB quota."},
        {"vh vault update 42 --desc \"Updated Description\" --quota 20GB",
         "Update the description and quota of the vault with ID 42."},
        {"vh vault delete myvault --owner alice", "Delete the vault named 'myvault' owned by user 'alice'."},
        {"vh vault restore 42", "Restore the deleted vault with ID 42 while it is pending deletion."},
        {"vh vault info 42", "Show information for the vault with ID 42."},
        {"vh vaults", "List all vaults accessible to the current user."},
        {"vh vault role assign 42 read-only -u bob", "Add user 'bob' to the 'read-only' role for the vault with ID 42."},
        {"vh vault keys export 42 --output /var/lib/vaulthalla/keyfile.pem --recipient ABCDEF1234567890",
         "Export the encryption key for the vault with ID 42 to '/var/lib/vaulthalla/keyfile.pem', encrypted for the GPG recipient with fingerprint 'ABCDEF1234567890'."},
        {"vh vault sync 42", "Manually trigger a sync for the vault with ID 42."},
        {"vh vault recovery status 42", "Show file recovery settings (snapshots, versioning) for the vault with ID 42."}
    };

    // ---- finalize tree ----
    cmd->subcommands = {
        listCmd,
        createCmd,
        removeCmd,
        restoreCmd,
        recoverCmd,
        joinCmd,
        leaveCmd,
        replicaCmd,
        deletedCmd,
        infoCmd,
        updateCmd,
        vroleCmd,
        keyCmd,
        formatCmd,
        migrateLayoutCmd,
        storageCmd,
        remoteCmd,
        syncCmd,
        recoveryCmd,
        readGrantCmd,
        identityCmd,
        opaqueCmd
    };

    return cmd;
}

std::shared_ptr<CommandBook> get(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = std::make_shared<CommandBook>();
    cmd->title = "Vault Commands";
    cmd->root = base(parent);
    return cmd;
}

}
