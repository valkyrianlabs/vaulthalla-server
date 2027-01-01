#include "ops/SetupGuide.hpp"

#include "config/Registry.hpp"
#include "db/Transactions.hpp"
#include "db/query/vault/Vault.hpp"
#include "json/Bounded.hpp"
#include "ops/Config.hpp"
#include "ops/MasterSecrets.hpp"
#include "ops/Pricing.hpp"
#include "ops/Recovery.hpp"
#include "ops/Trash.hpp"
#include "ops/VaultKeys.hpp"
#include "rbac/identities/User.hpp"
#include "vault/model/Vault.hpp"

#include <pqxx/pqxx>

#include <algorithm>
#include <array>
#include <stdexcept>
#include <utility>

namespace vh::ops::setup_guide {

namespace {

namespace budget = storage::s3::pricing;
using json = nlohmann::json;

void requireGuideAdmin(const Actor& actor) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may use the setup guide");
}

// ---- the row -------------------------------------------------------------------------------------------------------

Progress guideProgress() {
    return db::Transactions::exec("ops::setup_guide::progress", [](pqxx::work& txn) {
        Progress out;
        const auto rows = txn.exec("SELECT status, fresh, question, answers FROM setup_guide WHERE id = 1");
        if (rows.empty()) return out;
        const auto row = rows.front();
        out.status = row["status"].as<std::string>();
        out.fresh = row["fresh"].as<bool>();
        out.question = row["question"].as<std::optional<std::string>>();
        out.answers = vh::bounded_json::parse(row["answers"].as<std::string>());
        return out;
    });
}

// Adds answers and moves on, unless the setting was changed by itself (`alone`). Somebody who answers has started, unless
// the guide was finished before. The migration made the row.
void recordGuideAnswers(const Actor& actor, const json& answers, const std::string& lastQuestion, const bool alone) {
    db::Transactions::exec("ops::setup_guide::recordAnswers", [&](pqxx::work& txn) {
        txn.exec("UPDATE setup_guide SET answers = answers || $1::jsonb, updated_by = $3, updated_at = NOW(), "
                 "question = CASE WHEN $4 THEN question ELSE $2 END, "
                 "status = CASE WHEN $4 OR status = 'finished' THEN status ELSE 'started' END WHERE id = 1",
                 pqxx::params{answers.dump(), lastQuestion, actor->id, alone});
    });
}

// ---- what is true now ----------------------------------------------------------------------------------------------

// The server-wide budget, when there is one in force.
std::optional<budget::PriceBudgetPolicy> guideBudget(const Actor& actor) {
    for (auto& policy : pricing::listPolicies(actor, {.include_inactive = false}))
        if (policy.scope == pricing::Scope::Global && policy.is_active) return policy;
    return std::nullopt;
}

// "10.00000000" -> "10", "12.50000000" -> "12.5"
std::string guideAmount(std::string decimal) {
    if (decimal.find('.') == std::string::npos) return decimal;
    decimal.erase(decimal.find_last_not_of('0') + 1);
    if (decimal.ends_with('.')) decimal.pop_back();
    return decimal;
}

}

Situation situation(const Actor& actor, const std::optional<std::string>& origin) {
    requireGuideAdmin(actor);
    Situation now;
    const auto trash = vh::config::Registry::trash(true);   // an edit of the file by hand counts
    now.config = vh::config::Registry::get();
    now.config.trash = trash;
    now.passkey_host = now.config.auth.webauthn.rp_id;
    if (now.passkey_host.empty() && origin) now.passkey_host = passkeyHost(*origin);
#ifdef __APPLE__
    now.looks_up_prices = false;
#endif
    const auto vaults = db::query::vault::Vault::listLiveVaults();
    now.vaults = static_cast<unsigned int>(vaults.size());
    if (vaults.size() == 1) {
        const auto& only = *vaults.front();
        now.vault_id = only.id;
        now.vault_name = only.name;
        now.vault_has_bucket = only.type == vault::model::VaultType::S3;
        now.versions = recovery::status(actor, only.id).local_versioning;
    }
    auto keys = vault_keys::status(actor);
    std::erase_if(keys, [](const auto& k) { return k.deleted; });
    now.keys_exist = !keys.empty();
    now.keys_backed_up = now.keys_exist && std::ranges::all_of(keys, master_secrets::keysBackedUp);
    if (const auto b = guideBudget(actor); b && b->mode != budget::PriceBudgetMode::Off) {
        if (b->max_monthly_cost) now.warn_above = guideAmount(*b->max_monthly_cost);
        now.budget_limits = b->mode == budget::PriceBudgetMode::Enforce || b->max_daily_cost || b->max_run_cost;
        if (const auto currency = budget::normalizePriceBudgetCurrency(b->currency); currency != "USD") {
            now.budget_other = now.warn_above ? "Above " + *now.warn_above + " " + currency + " a month" : "A budget in " + currency;
            now.warn_above.reset();
        }
    }
    return now;
}

namespace {

// ---- saving --------------------------------------------------------------------------------------------------------

std::string guideAmountInput(const std::optional<std::string>& value) {
    const auto text = value.value_or(kSuggestedAmount);
    if (!budget::isValidPriceBudgetDecimal(text) || text.find_first_of("123456789") == std::string::npos)
        throw Invalid("enter an amount above zero, for example 10 or 12.50");
    return text;
}

void guideWarnAbove(const Actor& actor, const std::optional<std::string>& amount) {
    pricing::PolicySpec spec{.scope = pricing::Scope::Global, .mode = "warn", .currency = "USD",
                             .max_monthly_cost = guideAmountInput(amount)};
    // A stricter budget somebody set keeps its other limits and goes on stopping, not only warning.
    if (const auto was = guideBudget(actor)) {
        if (was->mode == budget::PriceBudgetMode::Enforce) spec.mode = "enforce";
        spec.max_run_cost = was->max_run_cost;
        spec.max_daily_cost = was->max_daily_cost;
        spec.allow_stale_catalog = was->allow_stale_catalog;
        spec.max_catalog_age_seconds = was->max_catalog_age_seconds;
    }
    (void)pricing::upsertPolicy(actor, spec);
}

void setGuideTrash(const Actor& actor, const Question& q, const std::string& choice, const bool confirm) {
    Config next;
    q.set(next, choice);
    (void)trash::setServer(actor, {.keep = vh::config::keepTimeToString(next.trash.keep), .confirm = confirm});
}

void setGuidePasskeys(Config& c, const std::string& choice, const std::string& host, const std::optional<std::string>& origin) {
    auto& w = c.auth.webauthn;
    if (choice == "no") {
        w.rp_id.clear();
        w.origins.clear();
    } else if (w.rp_id.empty() && origin) {
        w.rp_id = host;
        w.origins = {*origin};
    }
}

}

json get(const Actor& actor, const std::optional<std::string>& origin) {
    requireGuideAdmin(actor);
    return render(situation(actor, origin), guideProgress());
}

json state(const Actor& actor) {
    requireGuideAdmin(actor);
    const auto progress = guideProgress();
    return {{"status", progress.status}, {"question", progress.question ? json(*progress.question) : json(nullptr)}};
}

json answer(const Actor& actor, const Answer& a) {
    config::requireMayChange(actor, "", "only super admins may use the setup guide");
    const auto& q = question(a.question);
    if (std::ranges::find(q.choices, a.choice, &Choice::id) == q.choices.end())
        throw Invalid("'" + a.choice + "' is not a choice of the question '" + q.id + "'");
    const auto now = situation(actor, a.origin);
    const bool isSet = current(q, now).first == a.choice;
    if (const auto why = unavailable(q, a.choice, now); !why.empty() && !isSet) throw Conflict(why);

    if (q.id == "cost_warning") {
        // The amount may change while the choice doesn't.
        if (a.choice == "on") guideWarnAbove(actor, a.value);
        else if (now.warn_above) (void)pricing::disablePolicy(actor, pricing::Scope::Global, std::nullopt, std::nullopt);
    } else if (q.id == "vault" && !isSet && now.vaults < 2) {
        // Vaults and buckets are added by the commands that always did it (storage.vault.add, vault.remote.attach): this
        // answer follows from there.
        throw Conflict(now.vaults ? "add the bucket to the vault first" : "create the vault first");
    } else if (isSet || q.id == "vault" || q.id == "keys") {
        // Nothing to change. How the keys get backed up is not a setting: the answer only says it was read.
    } else if (q.id == "trash") {
        setGuideTrash(actor, q, a.choice, a.confirm);
    } else if (q.set) {
        (void)config::saveGuideSettings(actor, q.id, [&](Config& c) { q.set(c, a.choice); });
    } else if (q.id == "passkeys") {
        (void)config::saveGuideSettings(actor, q.id,
                                        [&](Config& c) { setGuidePasskeys(c, a.choice, now.passkey_host, a.origin); });
    } else if (q.id == "desktop") {
        (void)config::setDeviceRemote(actor, a.choice == "yes");
    } else if (q.id == "prices") {
        using enum vh::config::PricingSourcePolicy;
        (void)config::setPricingSourcePolicy(actor, a.choice == "self" ? Sovereign : SovereignWithCloudFallback);
    } else if (q.id == "versions") {
        recovery::LocalVersioningPatch patch;
        patch.enabled = a.choice == "last_10";
        if (*patch.enabled) patch.keep_last = kKeepVersions;
        (void)recovery::update(actor, *now.vault_id, {.local_versioning = patch});
    } else {
        throw std::logic_error("the setup guide's question '" + q.id + "' has no way to be saved");
    }
    recordGuideAnswers(actor, {{q.id, a.choice}}, q.id, a.alone);
    return get(actor, a.origin);
}

json useRecommended(const Actor& actor, const std::optional<std::string>& origin) {
    config::requireMayChange(actor, "", "only super admins may use the setup guide");
    const auto now = situation(actor, origin);
    const auto progress = guideProgress();
    json answers = json::object();
    std::vector<const Question*> settings;
    std::string names;
    for (const auto& q : questions()) {
        if (q.id == "keys" || answered(q, progress, now)) continue;
        const auto change = recommendedChange(q, now);
        // What stays counts as decided when it is one of the choices.
        if (const auto kept = change.value_or(current(q, now).first); !kept.empty()) answers[q.id] = kept;
        if (!change || q.id == "trash" || (!q.set && q.id != "passkeys")) continue;
        settings.push_back(&q);
        names += (names.empty() ? "" : ",") + q.id;
    }
    // Only ever longer than it was, so nothing goes. First: what still needs an approval stops here, before anything is saved.
    if (const auto& q = question("trash"); !answered(q, progress, now) && recommendedChange(q, now))
        setGuideTrash(actor, q, q.recommended, false);
    // One save, one confirmation.
    if (!settings.empty())
        (void)config::saveGuideSettings(actor, names, [&](Config& c) {
            for (const auto* q : settings) {
                if (q->set) q->set(c, q->recommended);
                else setGuidePasskeys(c, q->recommended, now.passkey_host, origin);
            }
        });
    if (answers.value("prices", "") == "self" && now.config.pricing.source_policy == vh::config::PricingSourcePolicy::Undecided)
        (void)config::setPricingSourcePolicy(actor, vh::config::PricingSourcePolicy::Sovereign);
    if (answers.value("cost_warning", "") == "on" && !now.warn_above) guideWarnAbove(actor, std::nullopt);
    recordGuideAnswers(actor, answers, questions().back().id, false);
    return get(actor, origin);
}

json setState(const Actor& actor, const std::string& status, const std::optional<std::string>& at) {
    requireGuideAdmin(actor);
    constexpr std::array allowed{"started", "later", "dismissed", "finished"};
    if (std::ranges::find(allowed, status) == allowed.end())
        throw Invalid("status must be started, later, dismissed or finished");
    if (at) (void)question(*at);
    db::Transactions::exec("ops::setup_guide::setState", [&](pqxx::work& txn) {
        // Looking at a finished guide again doesn't make it unfinished.
        txn.exec("UPDATE setup_guide SET question = COALESCE($2, question), updated_by = $3, updated_at = NOW(), "
                 "status = CASE WHEN status = 'finished' THEN status ELSE $1 END WHERE id = 1",
                 pqxx::params{status, at, actor->id});
    });
    return state(actor);
}

}
