#include "diag/rules/Service.hpp"

#include "audit/Trail.hpp"
#include "aws/Sessions.hpp"
#include "config/Registry.hpp"
#include "db/query/fixes/Fix.hpp"
#include "db/query/vault/APIKey.hpp"
#include "health/Findings.hpp"
#include "log/Registry.hpp"
#include "runtime/Deps.hpp"
#include "storage/s3/curl/Http.hpp"
#include "sync/Controller.hpp"
#include "sync/model/Event.hpp"

#include <fmt/format.h>

#include <algorithm>
#include <array>
#include <iterator>
#include <stdexcept>
#include <utility>

namespace vh::diag::rules {

namespace {

using Store = db::query::fixes::Fix;

// Where a trouble's request went, without a path: what is asked whether it answers again.
std::string fixAddress(const Trouble& t) {
    if (!t.key) return {};
    if (t.failure && t.failure->code == Code::AwsSignInUnreachable) {
        const auto key = db::query::vault::APIKey::getAPIKey(t.key->id);
        return key && key->roles_anywhere ? "https://" + aws::createSessionHost(*key->roles_anywhere) + "/" : std::string{};
    }
    auto address = t.key->endpoint.empty() ? "https://s3." + t.key->region + ".amazonaws.com" : t.key->endpoint;
    if (!address.contains("://")) address.insert(0, "https://");
    return address.substr(0, address.find('/', address.find("://") + 3)) + "/";
}

bool fixAddressAnswers(const Trouble& t) {
    const auto address = fixAddress(t);
    if (address.empty()) return false;
    const auto answer = storage::s3::curl::http::perform({.method = "HEAD", .url = address, .headers = {}, .body = {},
                                                          .timeout = std::chrono::seconds(10), .max_response_bytes = 4096});
    return answer.transport_ok && answer.status > 0 && answer.status < 500;   // a refusal is an answer, too
}

// The old session stays until AWS has issued the new one (Sessions::establish), so a wrong guess takes nothing away.
void fixSignIn(const Trouble& t) {
    const auto key = t.key ? db::query::vault::APIKey::getAPIKey(t.key->id) : nullptr;
    if (!key || !key->roles_anywhere) throw std::runtime_error("the bucket's API key has no certificate to sign in with");
    aws::sessions().establish(*key->roles_anywhere, "API key '" + key->name + "'");
}

std::optional<std::chrono::seconds> fixNextSyncIn(const vault::model::RemoteRef remote) {
    const auto& controller = runtime::Deps::get().syncController;
    if (!controller) return std::nullopt;
    const auto next = controller->nextPass(remote);
    if (next.state != sync::Controller::NextPass::State::Scheduled) return std::nullopt;
    return std::max(std::chrono::duration_cast<std::chrono::seconds>(next.at - std::chrono::system_clock::now()), std::chrono::seconds(0));
}

std::string fixNote(const std::string& text) {
    auto out = text.substr(0, 300);
    std::ranges::replace_if(out, [](const unsigned char c) { return c < 0x20; }, ' ');
    while (!out.empty() && (out.back() == '.' || out.back() == ' ')) out.pop_back();
    return out;
}

Fix fixBegun(const Rule& rule, const Trouble& t, const std::uint64_t id) {
    return {.rule = &rule, .id = id, .remote = t.remote, .vault_name = t.vault_name, .remote_name = t.remote_name,
            .finding = std::string(findingOf(t.kind)), .run_id = t.run_id, .code = t.failure ? t.failure->code : Code::Unknown,
            .value = valueOf(rule, t), .state = Fix::State::Trying, .automatic = true, .key_id = t.key ? t.key->id : 0};
}

}

void tell(const Fix& fix, const std::optional<std::uint32_t> actorId) {
    const bool begun = fix.state == Fix::State::Trying;
    nlohmann::json details{{"rule", fix.rule->id}, {"fix_id", fix.id}, {"run_id", fix.run_id}, {"automatic", fix.automatic},
                           {"outcome", idOf(fix.state)}};
    if (fix.remote.id) details["remote_id"] = fix.remote.id;
    if (!fix.value.empty()) details["value"] = fix.value;
    const auto who = fix.automatic ? std::string("system:fixes") : fix.by;
    vh::audit::record({.action = begun ? "diag.fix.apply" : "diag.fix.outcome",
                       .outcome = fix.state == Fix::State::NotHelped ? vh::audit::Outcome::Failure : vh::audit::Outcome::Success,
                       .actor_id = actorId, .actor = who, .vault_id = fix.remote.vault_id, .details = std::move(details)},
                      fmt::format("[diag] Vault {}: {} ({})", fix.remote.vault_id, sentence(fix), fix.rule->id));
    health::stateChanged();
}

Hands serverHands() {
    return {.config = [] { return config::Registry::fixes(); },
            .troubles = [] { return Store::troubles(); },
            .nextSyncIn = fixNextSyncIn,
            .answers = fixAddressAnswers,
            .signIn = fixSignIn,
            .syncNow = [](const vault::model::RemoteRef remote, const bool byItself) {
                using Trigger = sync::model::Event::Trigger;
                const auto& controller = runtime::Deps::get().syncController;
                return controller && controller->runNow(remote, static_cast<std::uint8_t>(byItself ? Trigger::RETRY : Trigger::MANUAL)) !=
                                         sync::Controller::RunNowResult::NoTask;
            },
            .restart = [](const vault::model::RemoteRef remote) {
                const auto& controller = runtime::Deps::get().syncController;
                return controller && controller->restartPass(remote) != sync::Controller::RunNowResult::NoTask;
            },
            .claimable = [](const Rule& rule, const Trouble& t) { return Store::claimable(rule, t); },
            .claim = [](const Rule& rule, const Trouble& t) { return Store::claim(rule, t); },
            .couldNot = [](const std::uint64_t id, const std::string& note) { Store::couldNot(id, note); },
            .settle = [] { return Store::settle(); },
            .tell = [](const Fix& fix) { tell(fix); }};
}

std::optional<std::string> carryOut(const Hands& hands, const Rule& rule, const Trouble& trouble, const std::uint64_t id, const bool byItself) {
    if (byItself && !mayRunByItself(rule.action)) throw std::logic_error("a remedy that only a person may apply was to run by itself");
    std::string why;
    try {
        switch (rule.action) {
        case Action::SignInAndSync:
            hands.signIn(trouble);
            [[fallthrough]];
        case Action::SyncNow:
        case Action::UseRegion:   // the key has the region by now (ops::diag)
            if (!hands.syncNow(trouble.remote, byItself)) why = "no sync is planned for the bucket";
            break;
        case Action::RestartSync:
            if (!hands.restart(trouble.remote)) why = "the sync had ended meanwhile";
            break;
        }
    } catch (const std::exception& e) {
        why = e.what();
    }
    if (why.empty()) return std::nullopt;
    why = fixNote(why);
    hands.couldNot(id, why);
    return why;
}

bool Watch::answersNow(const Trouble& trouble, const Clock::time_point now) {
    const bool signIn = trouble.failure && trouble.failure->code == Code::AwsSignInUnreachable;
    const auto address = (signIn ? "aws:" : "") + (trouble.key ? trouble.key->endpoint + "|" + trouble.key->region : std::string{});
    const auto [it, first] = asked_.try_emplace(address);
    auto& asked = it->second;
    if (first) {   // the sync failed a moment ago
        asked.next = now + kFirstAsk;
        return false;
    }
    if (now < asked.next) return false;
    if (hands_.answers(trouble)) {
        asked = {.next = now, .wait = kFirstAsk};   // for the other buckets of this address, too
        return true;
    }
    asked.wait = std::min(asked.wait * 2, kLongestAsk);
    asked.next = now + asked.wait;
    return false;
}

void Watch::pass(const Clock::time_point now) {
    for (const auto& fix : hands_.settle()) hands_.tell(fix);
    const auto config = hands_.config();
    if (!config.automatic) return;
    const auto troubles = hands_.troubles();
    bool outage = false;
    for (const auto& trouble : troubles)
        for (const auto& rule : table()) {
            if (rule.mode != Mode::Automatic || !(config.rules.*rule.on) || !rule.detects(trouble)) continue;
            const bool waits = rule.id == "outage_cleared";
            outage = outage || waits;
            const auto next = hands_.nextSyncIn(trouble.remote);
            if (!next || *next < kSoon || !hands_.claimable(rule, trouble)) continue;
            if (waits && !answersNow(trouble, now)) continue;
            const auto id = hands_.claim(rule, trouble);
            if (!id) continue;
            auto fix = fixBegun(rule, trouble, *id);
            hands_.tell(fix);
            if (const auto why = carryOut(hands_, rule, trouble, *id, true)) {
                fix.state = Fix::State::NotHelped;
                fix.note = *why;
                hands_.tell(fix);
            }
            break;   // one remedy at a time for a bucket
        }
    if (!outage) asked_.clear();
}

const std::shared_ptr<Service>& Service::instance() {
    static const auto service = std::make_shared<Service>();
    return service;
}

void Service::runLoop() {
    Watch watch(serverHands());
    while (lazySleep(kEvery)) {
        try {
            watch.pass(Watch::Clock::now());
        } catch (const std::exception& e) {   // the database is away: the next look finds what there is
            log::Registry::runtime()->debug("[FixService] Not looked: {}", e.what());
        }
    }
}

std::vector<Fix> offers(const config::FixesConfig& config, const std::vector<Trouble>& troubles,
                        const std::function<bool(vault::model::RemoteRef)>& tellsProgress) {
    std::vector<Fix> out;
    for (const auto& t : troubles) {
        if (t.kind == Trouble::Kind::StandsStill && !tellsProgress(t.remote)) continue;   // its row was left open, or it is at work that is silent for long
        for (const auto& rule : table()) {
            if (!(config.rules.*rule.on) || (rule.mode == Mode::Automatic && config.automatic) || !rule.detects(t)) continue;
            auto fix = fixBegun(rule, t, 0);
            fix.state = Fix::State::Offered;
            fix.automatic = false;
            out.push_back(std::move(fix));
        }
    }
    return out;
}

namespace {

bool fixTellsProgress(const vault::model::RemoteRef remote) {
    const auto& controller = runtime::Deps::get().syncController;
    return controller && controller->tellsProgress(remote);
}

}

std::vector<Trouble> standingStill() {
    auto troubles = Store::troubles();
    std::erase_if(troubles, [](const Trouble& t) { return t.kind != Trouble::Kind::StandsStill || !fixTellsProgress(t.remote); });
    return troubles;
}

Board board() noexcept {
    try {
        Board out{.open = Store::ofOpenIncidents(), .helped = Store::helpedSince(std::chrono::hours(24))};
        for (auto& offer : offers(config::Registry::fixes(), Store::troubles(), fixTellsProgress))
            if (std::ranges::none_of(out.open, [&](const Fix& f) {
                    return f.state == Fix::State::Trying && f.rule == offer.rule && f.remote == offer.remote && f.run_id == offer.run_id;
                }))
                out.open.push_back(std::move(offer));
        return out;
    } catch (const std::exception& e) {
        log::Registry::runtime()->debug("[FixService] Fixes not read: {}", e.what());
    } catch (...) {
    }
    return {};
}

std::vector<Fix> of(const std::string_view findingClass, const std::vector<std::uint32_t>& vaults, const std::vector<Fix>& open) {
    using Kind = Trouble::Kind;
    std::vector<Fix> out;
    if (std::ranges::none_of(std::array{Kind::Failed, Kind::Stalled, Kind::StandsStill}, [&](const Kind k) { return findingOf(k) == findingClass; }))
        return out;
    // What was tried stays with the incident, which may have begun as a stall and fail now.
    std::ranges::copy_if(open, std::back_inserter(out), [&](const Fix& f) {
        return std::ranges::contains(vaults, f.remote.vault_id) && (f.state != Fix::State::Offered || f.finding == findingClass);
    });
    return out;
}

}
