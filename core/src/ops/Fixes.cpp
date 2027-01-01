#include "ops/Fixes.hpp"

#include "config/Registry.hpp"
#include "db/query/fixes/Fix.hpp"
#include "diag/rules/Service.hpp"
#include "health/Catalog.hpp"
#include "ops/APIKeys.hpp"
#include "ops/Error.hpp"
#include "ops/Stats.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/permission/admin/keys/API.hpp"
#include "rbac/permission/vault/sync/Action.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "runtime/Deps.hpp"
#include "sync/Controller.hpp"

#include <algorithm>
#include <charconv>

namespace vh::ops::fixes {

namespace {

namespace known = ::vh::diag::rules;
using FixStore = db::query::fixes::Fix;

bool mayStartSync(const Actor& actor, const std::uint32_t vaultId) {
    using Perm = rbac::permission::vault::sync::SyncActionPermissions;
    return rbac::resolver::Vault::has<Perm>({.user = actor, .permission = Perm::Trigger, .vault_id = vaultId});
}

bool fixTells(const vault::model::RemoteRef remote) {
    const auto& controller = runtime::Deps::get().syncController;
    return controller && controller->tellsProgress(remote);
}

std::string regionOffered(const known::Trouble& trouble) {
    return trouble.failure && trouble.failure->upstream ? trouble.failure->upstream->region : std::string{};
}

}

nlohmann::json ruleJson(const known::Rule& rule, const ::vh::config::FixesConfig& config, const std::uint64_t applied, const std::uint64_t helped,
                        const std::time_t lastAt) {
    return {{"id", rule.id},
            {"title", rule.title},
            {"cause", rule.cause},
            {"remedy", rule.remedy},
            {"check", rule.check},
            {"mode", rule.mode == known::Mode::Automatic ? "automatic" : "offered"},
            {"enabled", config.rules.*rule.on},
            {"by_itself", rule.mode == known::Mode::Automatic && config.automatic && config.rules.*rule.on},
            {"setting", "fixes.rules." + std::string(rule.id)},
            {"applied", applied},
            {"helped", helped},
            {"last_at", lastAt ? nlohmann::json(static_cast<std::int64_t>(lastAt)) : nlohmann::json(nullptr)}};
}

nlohmann::json rules(const Actor& actor) {
    stats::requireSystem(actor, "the rules for fixes");
    const auto config = ::vh::config::Registry::fixes();
    const auto counts = FixStore::counts();
    auto out = nlohmann::json::array();
    for (const auto& rule : known::table()) {
        const auto it = counts.find(std::string(rule.id));
        const auto count = it == counts.end() ? FixStore::Count{} : it->second;
        out.push_back(ruleJson(rule, config, count.applied, count.helped, count.last_at));
    }
    return {{"automatic", config.automatic}, {"rules", std::move(out)}};
}

bool mayApply(const Actor& actor, const known::Fix& offer) {
    if (!actor || !mayStartSync(actor, offer.remote.vault_id)) return false;
    return offer.rule->action != known::Action::UseRegion || (offer.key_id != 0 && api_keys::mayEdit(actor, offer.key_id));
}

nlohmann::json apply(const Actor& actor, const Target& target) {
    requireActor(actor);
    const auto* rule = known::find(target.rule);
    if (!rule) throw NotFound("no rule '" + target.rule + "' (vh diag rules lists them)");
    if (!mayStartSync(actor, target.vault_id)) throw Denied("you do not have permission to trigger a sync for this vault");

    auto troubles = FixStore::troubles(target.vault_id);
    const auto offers = known::offers(::vh::config::Registry::fixes(), troubles, fixTells);
    std::vector<const known::Fix*> fitting;
    for (const auto& offer : offers)
        if (offer.rule == rule && (!target.remote_id || *target.remote_id == offer.remote.id)) fitting.push_back(&offer);
    if (fitting.empty()) throw Conflict("'" + target.rule + "' is not offered for this vault now: its cause is over, or the rule is switched off");
    if (fitting.size() > 1) throw Invalid("it is offered for several buckets of this vault: say which (remote_id)");
    auto fix = *fitting.front();
    const auto& trouble = *std::ranges::find(troubles, fix.remote, &known::Trouble::remote);

    // The setting first: its own checks (permission, a managed key, step-up, whether the key works) may refuse it.
    if (rule->action == known::Action::UseRegion) {
        const auto region = regionOffered(trouble);
        (void)api_keys::update(actor, static_cast<unsigned int>(trouble.key->id),
                               {.endpoint = known::endpointIn(trouble.key->endpoint, region), .region = region});
    }
    const auto id = FixStore::add(*rule, trouble, actor->name());
    if (!id) throw Conflict("this is being tried already");
    fix.id = *id;
    fix.state = known::Fix::State::Trying;
    fix.by = actor->name();
    fix.at = std::time(nullptr);
    known::tell(fix, actor->id);
    if (const auto why = known::carryOut(known::serverHands(), *rule, trouble, *id, false)) {
        fix.state = known::Fix::State::NotHelped;
        fix.note = *why;
        known::tell(fix, actor->id);
    }
    return {{"fix", fix}};
}

void markApplicable(const Actor& actor, ::vh::health::Snapshot& snapshot) {
    for (auto& finding : snapshot.findings)
        for (auto& fix : finding.fixes)
            if (fix.state == known::Fix::State::Offered) fix.can_apply = mayApply(actor, fix);
}

std::vector<known::Fix> offeredFor(const Actor& actor, const std::string& findingOrRun) {
    requireActor(actor);
    std::optional<vault::model::RemoteRef> bucket;
    std::uint64_t run = 0;
    const auto* end = findingOrRun.data() + findingOrRun.size();
    if (const auto [p, ec] = std::from_chars(findingOrRun.data(), end, run); ec == std::errc{} && p == end) {
        bucket = FixStore::bucketOfRun(run);
        if (!bucket || !mayStartSync(actor, bucket->vault_id)) throw NotFound("no sync run " + findingOrRun);
    } else if (!::vh::health::findClass(findingOrRun)) {
        throw NotFound("no health finding class '" + findingOrRun + "', and no number of a sync run");
    }
    auto offers = known::offers(::vh::config::Registry::fixes(), FixStore::troubles(bucket ? std::optional(bucket->vault_id) : std::nullopt), fixTells);
    std::erase_if(offers, [&](const known::Fix& offer) {
        return bucket ? offer.remote != *bucket : offer.finding != findingOrRun || !mayStartSync(actor, offer.remote.vault_id);
    });
    return offers;
}

}
