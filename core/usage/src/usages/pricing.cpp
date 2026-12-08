#include "usages.hpp"
#include "CommandUsage.hpp"

using namespace vh::protocols::shell;

namespace vh::protocols::shell::pricing {

static std::shared_ptr<CommandUsage> baseUsage(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    return cmd;
}

static const auto providerPos = Positional::WithAliases("provider", "S3 pricing provider key", {"provider_key"});
static const auto vaultPos = Positional::WithAliases("vault", "Vault ID or name", {"vault_id", "name"});
static const auto modeOpt = Optional::Multi("mode", "Budget policy mode", {"mode"}, {"off", "report", "warn", "enforce"});
static const auto currencyOpt = Optional::ManyToOne("currency", "Budget currency", {"currency"}, "currency");
static const auto maxRunOpt = Optional::ManyToOne("max_run", "Maximum per-run budget-safe S3 cost", {"max-run"}, "amount");
static const auto maxDailyOpt = Optional::ManyToOne("max_daily", "Maximum daily budget-safe S3 cost", {"max-daily"}, "amount");
static const auto maxMonthlyOpt = Optional::ManyToOne("max_monthly", "Maximum monthly budget-safe S3 cost", {"max-monthly"}, "amount");
static const auto allowStaleFlag = Flag::WithAliases("allow_stale_catalog", "Allow stale verified pricing catalog cache", {"allow-stale-catalog"});
static const auto noRequireVerifiedFlag = Flag::WithAliases("no_require_verified_catalog", "Do not require a strictly verified pricing catalog", {"no-require-verified-catalog"});
static const auto maxCatalogAgeOpt = Optional::ManyToOne("max_catalog_age", "Maximum stale catalog age in seconds", {"max-catalog-age"}, "seconds");
static const auto limitOpt = Optional::ManyToOne("limit", "Limit ledger rows", {"limit", "n"}, "limit");

static std::shared_ptr<CommandUsage> budgetList(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "List S3 price budget policies.";
    cmd->examples = {{"vh pricing budget list", "List configured S3 price budget policies."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> budgetSetGlobal(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"set-global"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Set the global S3 price budget policy.";
    cmd->optional = {modeOpt, currencyOpt, maxRunOpt, maxDailyOpt, maxMonthlyOpt, maxCatalogAgeOpt};
    cmd->optional_flags = {allowStaleFlag, noRequireVerifiedFlag};
    cmd->examples = {{"vh pricing budget set-global --mode warn --max-monthly 100 --currency USD", "Warn when the combined S3 monthly budget would exceed 100 USD."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> budgetSetProvider(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"set-provider"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Set a provider-scoped S3 price budget policy.";
    cmd->positionals = {providerPos};
    cmd->optional = {modeOpt, currencyOpt, maxRunOpt, maxDailyOpt, maxMonthlyOpt, maxCatalogAgeOpt};
    cmd->optional_flags = {allowStaleFlag, noRequireVerifiedFlag};
    cmd->examples = {{"vh pricing budget set-provider cloudflare-r2 --mode enforce --max-monthly 25 --max-run 5", "Enforce Cloudflare R2 S3 price budgets."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> budgetSetVault(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"set-vault"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Set a vault-scoped S3 price budget policy.";
    cmd->positionals = {vaultPos};
    cmd->optional = {modeOpt, currencyOpt, maxRunOpt, maxDailyOpt, maxMonthlyOpt, maxCatalogAgeOpt};
    cmd->optional_flags = {allowStaleFlag, noRequireVerifiedFlag};
    cmd->examples = {{"vh pricing budget set-vault 42 --mode enforce --max-run 1 --max-monthly 10", "Enforce S3 price budgets for vault 42."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> budgetDisableGlobal(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"disable-global"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Disable the global S3 price budget policy.";
    return cmd;
}

static std::shared_ptr<CommandUsage> budgetDisableProvider(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"disable-provider"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Disable a provider-scoped S3 price budget policy.";
    cmd->positionals = {providerPos};
    return cmd;
}

static std::shared_ptr<CommandUsage> budgetDisableVault(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"disable-vault"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Disable a vault-scoped S3 price budget policy.";
    cmd->positionals = {vaultPos};
    return cmd;
}

static std::shared_ptr<CommandUsage> budgetStatus(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"status"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Show S3 price budget policy and ledger status.";
    return cmd;
}

static std::shared_ptr<CommandUsage> budgetLedger(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"ledger"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "List recent S3 price budget ledger rows.";
    cmd->optional = {limitOpt};
    cmd->examples = {{"vh pricing budget ledger --limit 50", "Show the 50 most recent budget ledger rows."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> budget(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"budget", "budgets"};
    cmd->description = "Manage opt-in S3 price budget policies.";
    cmd->subcommands = {
        budgetList(cmd->weak_from_this()),
        budgetSetGlobal(cmd->weak_from_this()),
        budgetSetProvider(cmd->weak_from_this()),
        budgetSetVault(cmd->weak_from_this()),
        budgetDisableGlobal(cmd->weak_from_this()),
        budgetDisableProvider(cmd->weak_from_this()),
        budgetDisableVault(cmd->weak_from_this()),
        budgetStatus(cmd->weak_from_this()),
        budgetLedger(cmd->weak_from_this())
    };
    return cmd;
}

static const auto policyPos = Positional::WithAliases(
    "policy", "sovereign (Full Sovereignty) or cloud-fallback (Sovereignty with Cloud Fallback)", {"source"});

static std::shared_ptr<CommandUsage> sourceShow(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"show", "get"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Show where this server may get storage prices from (also `vh pricing source`).";
    cmd->examples = {{"vh pricing source", "Show the pricing source policy."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> sourceSet(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"set"};
    cmd->effect = CommandEffect::Write;
    cmd->description =
        "Choose where this server may get storage prices from (super admins). sovereign: Full Sovereignty, this "
        "server's own price bot and independent publishers you configure, nothing from Vaulthalla Cloud. "
        "cloud-fallback: Sovereignty with Cloud Fallback, Vaulthalla Cloud's signed price catalog while this server "
        "has no current prices of its own. Choosing enables no budget and no enforcement.";
    cmd->positionals = {policyPos};
    cmd->examples = {{"vh pricing source set sovereign", "Full Sovereignty."},
                     {"vh pricing source set cloud-fallback", "Sovereignty with Cloud Fallback."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> source(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"source"};
    cmd->description = "Show or choose the pricing source policy.";
    cmd->subcommands = {sourceShow(cmd->weak_from_this()), sourceSet(cmd->weak_from_this())};
    cmd->examples = {{"vh pricing source", "Show it."}, {"vh pricing source set sovereign", "Choose Full Sovereignty."}};
    return cmd;
}

static std::shared_ptr<CommandUsage> status(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = baseUsage(parent);
    cmd->aliases = {"status"};
    cmd->effect = CommandEffect::Read;
    cmd->description =
        "Show the price catalog's state: the source policy, whether pricing is administratively disabled, the active "
        "catalog's publisher and origin, when it was published and expires, each provider's last confirmed prices, "
        "this server's own price bot (its state, version, runtime contract, process id, last publish and last exit), "
        "and whether prices are current, stale or unavailable, and why.";
    cmd->examples = {{"vh pricing status", "Show the price catalog's state."}};
    return cmd;
}

std::shared_ptr<CommandBook> get(const std::weak_ptr<CommandUsage>& parent) {
    const auto book = std::make_shared<CommandBook>();
    book->title = "Pricing Commands";
    book->root = baseUsage(parent);
    book->root->aliases = {"pricing", "price"};
    book->root->description = "Manage the pricing source, S3 price estimates and price budget policies.";
    book->root->subcommands = {source(book->root->weak_from_this()), status(book->root->weak_from_this()),
                               budget(book->root->weak_from_this())};
    book->root->examples = {
        {"vh pricing source set sovereign", "Choose Full Sovereignty as the pricing source."},
        {"vh pricing status", "Show the price catalog's state."},
        {"vh pricing budget list", "List S3 price budget policies."},
        {"vh pricing budget set-provider cloudflare-r2 --mode enforce --max-monthly 25", "Set a provider S3 price budget."}
    };
    return book;
}

} // namespace vh::protocols::shell::pricing
