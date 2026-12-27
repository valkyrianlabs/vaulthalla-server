#include "ops/SettingsChange.hpp"

#include "db/query/sync/Policy.hpp"
#include "db/query/vault/Vault.hpp"
#include "device/Crypto.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Config.hpp"
#include "ops/Recovery.hpp"
#include "ops/SetupGuide.hpp"
#include "ops/Trash.hpp"
#include "ops/Vaults.hpp"
#include "rbac/identities/User.hpp"
#include "recovery/local/Versions.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/model/S3Vault.hpp"
#include "vault/model/Vault.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <ranges>
#include <stdexcept>
#include <utility>

namespace vh::ops::settings_change {

namespace {

using json = nlohmann::json;
namespace guide = vh::ops::setup_guide;
using VaultPtr = std::shared_ptr<vault::model::Vault>;
using Conflicts = sync::model::RemotePolicy::ConflictPolicy;

constexpr const char* kAsServer = "server";

void requireChangeAdmin(const Actor& actor) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may change settings");
}

// ---- one vault -----------------------------------------------------------------------------------------------------

const vault::model::S3Vault* changeBucketOf(const vault::model::Vault& v) { return dynamic_cast<const vault::model::S3Vault*>(&v); }

std::shared_ptr<sync::model::RemotePolicy> changePolicy(const vault::model::Vault& v) {
    return std::dynamic_pointer_cast<sync::model::RemotePolicy>(db::query::sync::Policy::getSync(v.id));
}

// Who wins matters only where files can change on both sides: a bucket others can write to, and a vault that takes that in.
bool changeHasConflicts(const vault::model::Vault& v) {
    const auto* s3 = changeBucketOf(v);
    if (!s3 || s3->encrypt_upstream) return false;
    const auto policy = changePolicy(v);
    return policy && policy->strategy != sync::model::RemotePolicy::Strategy::Mirror;
}

// A vault held here as another server's copy is that server's to decide about.
std::vector<VaultPtr> changeableVaults() {
    std::vector<VaultPtr> out;
    for (const auto& v : db::query::vault::Vault::listLiveVaults())
        if (v && !mirror::access::held(v->id)) out.push_back(v);
    std::ranges::sort(out, {}, [](const auto& v) { return v->name; });
    return out;
}

bool changeAppliesTo(const Part& p, const vault::model::Vault& v) {
    return p.vault && (p.id != "conflicts" || changeHasConflicts(v));
}

VaultPtr changeVault(const Part& p, const uint32_t id) {
    for (const auto& v : changeableVaults())
        if (v->id == id) {
            if (!changeAppliesTo(p, *v)) throw Conflict("'" + p.name + "' isn't set for this vault");
            return v;
        }
    throw NotFound("vault not found");
}

// A time in the trash as the guide says it: its choice, if it is one, and the words.
std::pair<std::string, std::string> changeTime(const int64_t seconds) {
    guide::Situation at;
    at.config.trash.keep = std::chrono::seconds(seconds);
    return guide::current(guide::question("trash"), at);
}

// The question for one vault, and what it has now. Its choices say themselves why one of them can't be taken.
struct VaultQuestion {
    guide::Question q;
    std::string choice, words;                             // what is set
    std::vector<std::pair<std::string, std::string>> no;   // choice -> why not
};

VaultQuestion changeVaultTrash(const Actor& actor, const vault::model::Vault& v) {
    const auto keep = trash::keep(actor, v.id);
    VaultQuestion out{.q = guide::question("trash")};
    out.q.title = "How long should “" + v.name + "” keep deleted files?";
    out.q.applies = "Works at once, also for what is in this vault’s trash already";
    out.q.keys.clear();
    out.q.recommended = kAsServer;
    const auto server = changeTime(keep.server_seconds).second;
    out.q.choices.insert(out.q.choices.begin(),
                         {kAsServer, "Like the whole server", "Now: " + server + ". It follows when that changes.", "Like the whole server: " + server});
    if (keep.least_seconds > 0) out.no.emplace_back("off", "Its bucket can replace files too, so they stay for at least an hour.");
    if (!keep.setting) out.choice = kAsServer;
    else std::tie(out.choice, out.words) = changeTime(*keep.setting);
    return out;
}

VaultQuestion changeVaultVersions(const vault::model::Vault& v) {
    guide::Situation now;
    now.vaults = 1;
    now.versions = vh::recovery::local::versioningPolicy(v.id);
    VaultQuestion out{.q = guide::question("versions")};
    out.q.title = "Keep earlier versions of the files in “" + v.name + "”?";
    out.q.applies = "Works at once";
    std::tie(out.choice, out.words) = guide::current(out.q, now);
    return out;
}

VaultQuestion changeVaultConflicts(const vault::model::Vault& v) {
    VaultQuestion out{.q = {.id = "conflicts", .step = "", .name = "Who wins in a conflict",
                            .title = "A file in “" + v.name + "” was changed here and in the bucket. Which one counts?",
                            .text = "That is only about files changed on both sides since the last sync. Everything else goes across by itself.",
                            .keep_in_mind = "The other one is replaced. Here it waits in the trash first, in the bucket it doesn’t.",
                            .applies = "Counts from the next sync",
                            .choices = {{"keep_newest", "The later one", "Right for most. It judges by time alone.", "The later one"},
                                        {"keep_local", "The one here", "For a bucket only Vaulthalla should write to.", "The one here"},
                                        {"keep_remote", "The one in the bucket", "For a bucket another program fills.", "The one in the bucket"},
                                        {"ask", "Ask me", "The file waits under Sync conflicts until somebody decides.", "Asks"}}}};
    switch (changePolicy(v)->conflict_policy) {
        case Conflicts::KeepNewest: out.choice = "keep_newest"; break;
        case Conflicts::KeepLocal: out.choice = "keep_local"; break;
        case Conflicts::KeepRemote: out.choice = "keep_remote"; break;
        case Conflicts::Ask: out.choice = "ask"; break;
    }
    return out;
}

// Not saved here: a bucket is added and removed on the vault's settings page, step by step.
VaultQuestion changeVaultPlace(const vault::model::Vault& v) {
    const bool bucket = changeBucketOf(v);
    VaultQuestion out{.q = {.id = "place", .step = "", .name = "Where its files are",
                            .title = "Where should “" + v.name + "” keep its files?",
                            .text = "On this server alone, or with a provider such as AWS or Cloudflare R2 as well.",
                            .keep_in_mind = "On this server alone, its disk holds the only copy, unless you back it up.",
                            .choices = {{"disk", "On this server", "Encrypted on its own disk.", "On this server"},
                                        {"bucket", "In a bucket as well", "You need an account with a provider.", "In a bucket as well"}}},
                      .choice = bucket ? "bucket" : "disk"};
    if (bucket) out.no.emplace_back("disk", "A bucket is taken off in the vault’s settings, under its remote storage.");
    return out;
}

VaultQuestion changeVaultQuestion(const Actor& actor, const Part& p, const vault::model::Vault& v) {
    auto out = p.id == "trash" ? changeVaultTrash(actor, v) : p.id == "versions" ? changeVaultVersions(v)
             : p.id == "conflicts" ? changeVaultConflicts(v) : changeVaultPlace(v);
    if (!out.choice.empty()) out.words = std::ranges::find(out.q.choices, out.choice, &guide::Choice::id)->answer;
    return out;
}

json changeVaultJson(const VaultQuestion& v) {
    json choices = json::array();
    for (const auto& c : v.q.choices) {
        const auto no = std::ranges::find(v.no, c.id, &std::pair<std::string, std::string>::first);
        choices.push_back({{"id", c.id}, {"title", c.title}, {"text", c.text}, {"unavailable", no == v.no.end() ? "" : no->second}});
    }
    return {{"id", v.q.id}, {"name", v.q.name}, {"title", v.q.title}, {"text", v.q.text}, {"keep_in_mind", v.q.keep_in_mind},
            {"applies", v.q.applies}, {"keys", v.q.keys}, {"choices", std::move(choices)}, {"recommended", v.q.recommended},
            {"current", v.choice}, {"preselected", v.choice}, {"answer", v.words}, {"answered", true}, {"value", nullptr}};
}

// ---- the whole server ------------------------------------------------------------------------------------------------

// What undo puts back in config.yaml, one part's own keys.
void changeCopy(const std::string& id, guide::Config& into, const guide::Config& from) {
    if (id == "deleted_vaults") into.vaults.retention_window = from.vaults.retention_window;
    else if (id == "second_step") into.auth.mfa.policy = from.auth.mfa.policy;
    else if (id == "passkeys") {
        into.auth.webauthn.rp_id = from.auth.webauthn.rp_id;
        into.auth.webauthn.origins = from.auth.webauthn.origins;
    } else if (id == "idle") {
        into.services.connection_lifecycle_manager.idle_timeout_minutes = from.services.connection_lifecycle_manager.idle_timeout_minutes;
    } else if (id == "links") {
        into.sharing.enabled = from.sharing.enabled;
        into.sharing.enable_anonymous = from.sharing.enable_anonymous;
        into.sharing.enable_email_validated = from.sharing.enable_email_validated;
    } else if (id == "previews") into.caching.max_size_mb = from.caching.max_size_mb;
    else if (id == "history") into.auditing.trail.retention_days = from.auditing.trail.retention_days;
    else throw std::logic_error("no way to put '" + id + "' back");
}

trash::ServerChange changeServerTrash(const std::string& choice, const bool confirm = false) {
    guide::Config next;
    guide::question("trash").set(next, choice);
    return {.keep = vh::config::keepTimeToString(next.trash.keep), .confirm = confirm};
}

std::optional<int64_t> changeVaultSeconds(const std::string& choice) {
    if (choice == kAsServer) return std::nullopt;
    guide::Config next;
    guide::question("trash").set(next, choice);
    return next.trash.keep.count();
}

// ---- putting it back ---------------------------------------------------------------------------------------------------

using Back = std::function<void(const Actor&, bool confirm)>;

struct Undo {
    std::string id;
    uint32_t user{};
    Ask of;
    std::string saved;          // what is set as long as nobody changes it again
    Back back;
};

// The last changes, in memory: undo is for the minute after, not a history.
constexpr std::size_t kUndos = 64;
std::mutex changeUndoMutex;
std::vector<Undo> changeUndos;

std::string changeRemember(const Actor& actor, const Ask& of, std::string saved, Back back) {
    Undo entry{.id = device::crypto::randomHex(16), .user = actor->id, .of = of, .saved = std::move(saved), .back = std::move(back)};
    std::scoped_lock lock(changeUndoMutex);
    if (changeUndos.size() >= kUndos) changeUndos.erase(changeUndos.begin());
    changeUndos.push_back(entry);
    return entry.id;
}

Back changeVaultBack(const Actor& actor, const Part& p, const vault::model::Vault& v) {
    const auto id = v.id;
    if (p.id == "trash")
        return [id, was = trash::keep(actor, id).setting](const Actor& a, const bool confirm) { (void)trash::setKeep(a, id, was, confirm); };
    if (p.id == "conflicts")
        return [id, was = sync::model::to_string(changePolicy(v)->conflict_policy)](const Actor& a, bool) {
            (void)vaults::update(a, {.id = id, .sync = {.conflict_policy = was}});
        };
    const auto was = vh::recovery::local::versioningPolicy(id);
    return [id, was](const Actor& a, bool) {
        (void)recovery::update(a, id, {.local_versioning = recovery::LocalVersioningPatch{
                                           .enabled = was.enabled, .keep_last = was.keep_last.value_or(0),
                                           .max_age_days = was.max_age_days.value_or(0), .quota_bytes = was.quota_bytes.value_or(0)}});
    };
}

// How to set what is set now, taken before a save. None: nothing can.
Back changeServerBack(const Part& p, const guide::Situation& now, const json& question) {
    if (p.id == "trash")
        return [was = vh::config::keepTimeToString(now.config.trash.keep)](const Actor& a, const bool confirm) {
            (void)trash::setServer(a, {.keep = was, .confirm = confirm});
        };
    if (p.id == "desktop")
        return [was = now.config.device_server.remote](const Actor& a, bool) { (void)config::setDeviceRemote(a, was); };
    if (p.id == "prices") {
        const auto was = now.config.pricing.source_policy;
        if (was == vh::config::PricingSourcePolicy::Undecided) return {};
        return [was](const Actor& a, bool) { (void)config::setPricingSourcePolicy(a, was); };
    }
    if (p.id == "cost_warning") {
        const auto choice = question.at("current").get<std::string>();
        if (choice.empty()) return {};
        return [choice, amount = question.at("value").get<std::string>()](const Actor& a, bool) {
            (void)guide::answer(a, {.question = "cost_warning", .choice = choice, .value = amount, .alone = true});
        };
    }
    return [id = p.id, was = now.config](const Actor& a, bool) {
        (void)config::saveGuideSettings(a, id, [&](guide::Config& c) { changeCopy(id, c, was); });
    };
}

// ---- a change ----------------------------------------------------------------------------------------------------------

// A change that can be made: checked, and in words.
struct Planned {
    const Part& part;
    VaultPtr vault;              // none: the whole server
    json question;
    std::string from, to;
    bool same{};                 // it is set already
    trash::Warning less;         // less time in the trash: what that means for the files in it
};

std::string changeAnswer(const json& question) { return question.at("answer").get<std::string>(); }

// Nothing is preselected but what is set: somebody who changes one thing isn't being set up.
json changeServerQuestion(const Part& p, const guide::Situation& now) {
    return guide::renderQuestion(guide::question(p.id), now, {.status = "finished", .fresh = false});
}

Planned changePlan(const Actor& actor, const Change& change) {
    const auto& p = part(change.of.part);
    Planned out{.part = p, .vault = change.of.vault_id ? changeVault(p, *change.of.vault_id) : nullptr,
                .question = question(actor, change.of), .from = {}, .to = {}, .same = false, .less = {}};
    if (p.id == "keys" || p.id == "place") throw Conflict("this isn't saved here");
    const auto& choices = out.question.at("choices");
    const auto chosen = std::ranges::find_if(choices, [&](const json& c) { return c.at("id").get<std::string>() == change.choice; });
    if (chosen == choices.end()) throw Invalid("'" + change.choice + "' is not a choice of '" + p.id + "'");
    out.from = changeAnswer(out.question);
    out.to = chosen->at("title").get<std::string>();
    out.same = out.question.at("current").get<std::string>() == change.choice;
    if (p.id == "cost_warning" && change.choice == "on") {
        const auto amount = change.value.value_or(out.question.at("value").get<std::string>());
        out.to = "Above " + amount + " dollars a month";
        out.same = out.same && amount == out.question.at("value").get<std::string>();
    }
    if (out.same) return out;
    if (const auto why = chosen->at("unavailable").get<std::string>(); !why.empty()) throw Conflict(why);
    if (p.id == "trash")
        out.less = out.vault ? trash::keepWarning(actor, out.vault->id, changeVaultSeconds(change.choice))
                             : trash::serverWarning(actor, changeServerTrash(change.choice));
    return out;
}

// Vaults with a setting of their own keep it when the server's changes.
std::string changeKeepTheirOwn(const Actor& actor) {
    std::vector<std::string> own;
    for (const auto& v : changeableVaults())
        if (trash::keep(actor, v->id).setting) own.push_back("“" + v->name + "”");
    if (own.empty()) return {};
    if (own.size() == 1) return own.front() + " has a time of its own and keeps it.";
    if (own.size() > 3) return std::to_string(own.size()) + " vaults have a time of their own and keep it.";
    std::string names = own.front();
    for (std::size_t i = 1; i < own.size(); ++i) names += (i + 1 == own.size() ? " and " : ", ") + own[i];
    return names + " have a time of their own and keep it.";
}

Changed changeResult(const Planned& p) {
    return {.part = p.part.id, .vault_id = p.vault ? std::optional<uint32_t>(p.vault->id) : std::nullopt, .from = p.from, .to = p.to};
}

}

json question(const Actor& actor, const Ask& ask) {
    requireChangeAdmin(actor);
    const auto& p = part(ask.part);
    if (ask.vault_id) return changeVaultJson(changeVaultQuestion(actor, p, *changeVault(p, *ask.vault_id)));
    if (!p.server) throw Invalid("'" + p.name + "' is set for one vault: name it");
    return changeServerQuestion(p, guide::situation(actor, ask.origin));
}

json toJson(const Changed& c) {
    return {{"part", c.part}, {"vault_id", c.vault_id ? json(*c.vault_id) : json(nullptr)}, {"from", c.from}, {"to", c.to},
            {"undo", c.undo ? json(*c.undo) : json(nullptr)}};
}

json render(const guide::Situation& now, const std::vector<VaultParts>& vaults) {
    json out{{"topics", json::array()}, {"parts", json::array()}, {"vaults", json::array()}};
    for (const auto& t : topics()) out["topics"].push_back({{"id", t.id}, {"title", t.title}, {"text", t.text}, {"say", t.say}});
    for (const auto& p : parts())
        out["parts"].push_back({{"id", p.id}, {"topic", p.topic}, {"name", p.name}, {"say", p.say}, {"words", p.words},
                                {"server", p.server}, {"vault", p.vault},
                                {"answer", p.server ? changeAnswer(changeServerQuestion(p, now)) : std::string()}});
    for (const auto& v : vaults) {
        json own = json::array();
        for (const auto& s : v.parts) own.push_back({{"id", s.part}, {"answer", s.answer}, {"own", s.own}});
        out["vaults"].push_back({{"id", v.id}, {"name", v.name}, {"parts", std::move(own)}});
    }
    return out;
}

json get(const Actor& actor, const std::optional<std::string>& origin) {
    requireChangeAdmin(actor);
    std::vector<VaultParts> vaults;
    for (const auto& v : changeableVaults()) {
        VaultParts own{.id = v->id, .name = v->name, .parts = {}};
        for (const auto& p : parts()) {
            if (!changeAppliesTo(p, *v)) continue;
            const auto q = changeVaultQuestion(actor, p, *v);
            own.parts.push_back({.part = p.id, .answer = q.words, .own = q.choice != kAsServer});
        }
        vaults.push_back(std::move(own));
    }
    return render(guide::situation(actor, origin), vaults);
}

json review(const Actor& actor, const Change& change) {
    requireChangeAdmin(actor);
    const auto plan = changePlan(actor, change);
    auto out = toJson(changeResult(plan));
    out.erase("undo");
    out["same"] = plan.same;
    out["gone"] = plan.less.text.empty() ? json(nullptr) : json(plan.less.text);
    out["effects"] = json::array();
    if (plan.same) return out;
    // What goes says when as well.
    if (const auto applies = plan.question.at("applies").get<std::string>(); plan.less.text.empty() && !applies.empty())
        out["effects"].push_back(applies + ".");
    if (plan.part.id == "trash" && !plan.vault)
        if (const auto own = changeKeepTheirOwn(actor); !own.empty()) out["effects"].push_back(own);
    return out;
}

json save(const Actor& actor, const Change& change) {
    requireChangeAdmin(actor);
    const auto plan = changePlan(actor, change);
    auto out = changeResult(plan);
    if (plan.same) return toJson(out);

    Back back;
    if (plan.vault) {
        const auto id = plan.vault->id;
        back = changeVaultBack(actor, plan.part, *plan.vault);
        if (plan.part.id == "trash") (void)trash::setKeep(actor, id, changeVaultSeconds(change.choice), change.confirm);
        else if (plan.part.id == "conflicts") (void)vaults::update(actor, {.id = id, .sync = {.conflict_policy = change.choice}});
        else {
            recovery::LocalVersioningPatch patch;
            patch.enabled = change.choice == "last_10";
            if (*patch.enabled) patch.keep_last = guide::kKeepVersions;
            (void)recovery::update(actor, id, {.local_versioning = patch});
        }
    } else {
        back = changeServerBack(plan.part, guide::situation(actor, change.of.origin), plan.question);
        (void)guide::answer(actor, {.question = plan.part.id, .choice = change.choice, .value = change.value,
                                    .origin = change.of.origin, .confirm = change.confirm, .alone = true});
    }
    // What went for good can't be taken back, so nothing pretends to.
    if (!plan.less.deletes && back)
        out.undo = changeRemember(actor, change.of, changeAnswer(question(actor, change.of)), std::move(back));
    return toJson(out);
}

json undo(const Actor& actor, const std::string& id, const bool confirm) {
    requireChangeAdmin(actor);
    const auto entry = [&] {
        std::scoped_lock lock(changeUndoMutex);
        const auto it = std::ranges::find_if(changeUndos, [&](const auto& u) { return u.id == id && u.user == actor->id; });
        if (it == changeUndos.end()) throw NotFound("this can't be undone any more. Change it again instead");
        return *it;
    }();
    const auto was = changeAnswer(question(actor, entry.of));
    if (was != entry.saved) throw Conflict("somebody has changed this since, so nothing was undone");
    entry.back(actor, confirm);
    {
        std::scoped_lock lock(changeUndoMutex);
        std::erase_if(changeUndos, [&](const auto& u) { return u.id == id; });
    }
    return toJson({.part = entry.of.part, .vault_id = entry.of.vault_id, .from = was, .to = changeAnswer(question(actor, entry.of))});
}

}
