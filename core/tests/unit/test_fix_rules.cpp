// The causes the server knows a fix for (diag/rules): what each rule sees, that only harmless ones run by themselves, once per
// incident, and the sentences a person reads. The server behind them is a fake, and time is a number.

#include "diag/rules/Service.hpp"
#include "storage/s3/Reasons.hpp"

#include <nlohmann/json.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <set>
#include <string>
#include <vector>

namespace vh::test_fix_rules {

using namespace std::chrono_literals;
using namespace vh::diag;
using namespace vh::diag::rules;
using S3 = vault::model::S3Provider;

Trouble failed(const Code code, const std::string& said = {}, const std::string& region = {}) {
    return {.remote = {.vault_id = 7, .id = 3}, .vault_name = "photos", .kind = Trouble::Kind::Failed, .run_id = 40, .runs = 4,
            .failure = diag::failure({.code = code, .upstream = diag::upstream(400, said, "R1", region)}, Stage::Upload, "PUT private/taxes.pdf"),
            .key = Trouble::Key{.id = 5, .provider = S3::AWS, .region = "us-east-1", .endpoint = "https://s3.us-east-1.amazonaws.com", .buckets = 1}};
}

std::vector<std::string> seenBy(const Trouble& t) {
    std::vector<std::string> out;
    for (const auto& rule : table())
        if (rule.detects(t)) out.emplace_back(rule.id);
    return out;
}
using Ids = std::vector<std::string>;

TEST(FixRules, EachCodeIsSeenByItsOwnRuleAndEveryOtherByNone) {
    const std::set<Code> outage{Code::NetDns, Code::NetConnect, Code::NetTimeout, Code::NetLost, Code::NetTls, Code::NetFailed, Code::S3Unavailable,
                                Code::S3RequestTimeout, Code::S3BadAnswer, Code::AwsSignInUnreachable};
    const std::set<Code> planAgain{Code::ManifestConflict, Code::ManifestUnsettled, Code::S3Changed};
    for (const auto& entry : catalog()) {
        auto t = failed(entry.code, "Anything", "eu-west-1");
        t.key->roles_anywhere = true;
        const auto want = outage.contains(entry.code)          ? Ids{"outage_cleared"}
                          : planAgain.contains(entry.code)     ? Ids{"plan_again"}
                          : entry.code == Code::S3ExpiredCredentials ? Ids{"sign_in_again"}
                          : entry.code == Code::S3WrongRegion  ? Ids{"use_region"}
                                                               : Ids{};
        EXPECT_EQ(seenBy(t), want) << entry.id;
        t.kind = Trouble::Kind::StandsStill;
        EXPECT_EQ(seenBy(t), Ids{}) << entry.id << ": one that runs hasn't failed";
    }
    auto untold = failed(Code::NetTimeout);
    untold.failure.reset();
    EXPECT_EQ(seenBy(untold), Ids{}) << "a failure nobody recorded the cause of";
}

TEST(FixRules, AStoredKeyAndASharedOneAreLeftAlone) {
    EXPECT_EQ(seenBy(failed(Code::S3ExpiredCredentials)), Ids{}) << "nothing here can renew a stored access key";
    auto refused = failed(Code::S3BadCredentials, "InvalidToken");
    refused.key->roles_anywhere = true;
    EXPECT_EQ(seenBy(refused), Ids{"sign_in_again"});
    refused.failure->upstream->code = "InvalidAccessKeyId";
    EXPECT_EQ(seenBy(refused), Ids{}) << "signing in again brings back the same";

    const auto region = [](const auto change) {
        auto t = failed(Code::S3WrongRegion, "PermanentRedirect", "eu-west-1");
        change(t);
        return seenBy(t);
    };
    EXPECT_EQ(region([](auto&) {}), Ids{"use_region"});
    EXPECT_EQ(region([](auto& t) { t.key->buckets = 2; }), Ids{}) << "the other bucket may be where the key says";
    EXPECT_EQ(region([](auto& t) { t.key->cloud_issued = true; }), Ids{});
    EXPECT_EQ(region([](auto& t) { t.key->provider = S3::BackblazeB2; }), Ids{});
    EXPECT_EQ(region([](auto& t) { t.key->endpoint = "https://minio.example.com"; }), Ids{});
    EXPECT_EQ(region([](auto& t) { t.failure->upstream->region = ""; }), Ids{}) << "AWS didn't name one";
    EXPECT_EQ(region([](auto& t) { t.failure->upstream->region = "evil.example.com/x"; }), Ids{});
}

TEST(FixRules, OnlySilenceOfAnHourIsAStandstill) {
    Trouble t{.remote = {.vault_id = 7}, .kind = Trouble::Kind::StandsStill, .run_id = 9, .quiet = 59min};
    EXPECT_EQ(seenBy(t), Ids{});
    t.quiet = 60min;
    EXPECT_EQ(seenBy(t), Ids{"restart_sync"});
}

// What a remedy may be to run by itself. None of the actions deletes or replaces anything: what a fake server sees of them is below.
TEST(FixRules, WhatRunsByItselfChangesNoSettingEndsNoWorkAndCostsNoMoreThanARetry) {
    std::set<std::string_view> ids;
    for (const auto& rule : table()) {
        EXPECT_TRUE(ids.insert(rule.id).second) << rule.id;
        EXPECT_EQ(find(rule.id), &rule);
        EXPECT_NE(rule.on, nullptr);
        for (const auto text : {rule.title, rule.cause, rule.remedy, rule.check, rule.done, rule.tried, rule.offer, rule.button})
            EXPECT_FALSE(text.empty()) << rule.id;
        if (rule.mode != Mode::Automatic) continue;
        const auto t = traitsOf(rule.action);
        EXPECT_TRUE(t.keeps_settings && t.keeps_work && t.costs_a_retry) << rule.id;
    }
    EXPECT_FALSE(mayRunByItself(Action::UseRegion));
    EXPECT_FALSE(mayRunByItself(Action::RestartSync));
    EXPECT_EQ(find("use_region")->mode, Mode::Offered);
    EXPECT_EQ(find("restart_sync")->mode, Mode::Offered);
    EXPECT_EQ(find("nonsense"), nullptr);
}

TEST(FixRules, AnAddressMovesToAnotherRegionOfTheSameAws) {
    EXPECT_EQ(endpointIn("https://s3.us-east-1.amazonaws.com", "eu-west-1"), "https://s3.eu-west-1.amazonaws.com");
    EXPECT_EQ(endpointIn("https://s3.amazonaws.com/", "eu-west-1"), "https://s3.eu-west-1.amazonaws.com");
    EXPECT_EQ(endpointIn("https://s3.dualstack.us-east-1.amazonaws.com", "eu-west-1"), "https://s3.dualstack.eu-west-1.amazonaws.com");
    EXPECT_EQ(endpointIn("https://s3.cn-north-1.amazonaws.com.cn", "cn-northwest-1"), "https://s3.cn-northwest-1.amazonaws.com.cn");
    EXPECT_FALSE(endpointIn("https://s3.us-east-1.amazonaws.com", "cn-north-1"));
    EXPECT_FALSE(endpointIn("https://bucket.vpce-1a2b.s3.us-east-1.vpce.amazonaws.com", "eu-west-1")) << "a private address is in its region only";
    EXPECT_FALSE(endpointIn("https://s3.us-east-1.amazonaws.com.evil.com", "eu-west-1"));
    EXPECT_FALSE(endpointIn("https://s3.us-east-1.amazonaws.com", "eu-west-1.evil.com"));
}

TEST(FixRules, TheProvidersAnswerNamesTheRegion) {
    const auto of = [](const std::string& body, const std::string& headers, const long status = 400) {
        const auto reason = storage::s3::reasons::ofAnswer(status, body, headers);
        return std::pair(reason.code, reason.upstream ? reason.upstream->region : "none");
    };
    const auto malformed = "<Error><Code>AuthorizationHeaderMalformed</Code><Message>x</Message><Region>eu-west-1</Region></Error>";
    EXPECT_EQ(of(malformed, ""), std::pair(Code::S3WrongRegion, std::string("eu-west-1")));
    EXPECT_EQ(of("<Error><Code>PermanentRedirect</Code></Error>", "HTTP/1.1 301 Moved\r\nx-amz-bucket-region: eu-north-1\r\n\r\n", 301),
              std::pair(Code::S3WrongRegion, std::string("eu-north-1")));
    EXPECT_EQ(of("<Error><Code>AccessDenied</Code><Region>eu-west-1</Region></Error>", "", 403), std::pair(Code::S3AccessDenied, std::string{}));
    const auto stored = diag::stored(diag::failure(storage::s3::reasons::ofAnswer(400, malformed), Stage::Upload, ""));
    EXPECT_EQ(fromStored(stored, "x")->upstream->region, "eu-west-1") << stored;
}

// ---- The one that carries them out ----

struct FakeServer {
    config::FixesConfig config;
    std::vector<Trouble> troubles;
    std::optional<std::chrono::seconds> nextSync = 1h;
    bool up = true, syncs = true;
    std::string signInError;
    bool claimed = false;
    std::vector<Fix> settled;
    std::vector<std::string> did;
    std::vector<Fix> told;
    Watch watch{hands()};
    Watch::Clock::time_point now{};

    Hands hands() {
        return {.config = [this] { return config; },
                .troubles = [this] { return troubles; },
                .nextSyncIn = [this](auto) { return nextSync; },
                .answers = [this](const Trouble&) { did.emplace_back("ask"); return up; },
                .signIn = [this](const Trouble&) { did.emplace_back("sign in"); if (!signInError.empty()) throw std::runtime_error(signInError); },
                .syncNow = [this](auto, const bool byItself) { did.emplace_back(byItself ? "sync" : "sync for somebody"); return syncs; },
                .restart = [this](auto) { did.emplace_back("restart"); return syncs; },
                .claimable = [this](const Rule&, const Trouble&) { return !claimed; },
                .claim = [this](const Rule&, const Trouble&) -> std::optional<std::uint64_t> {
                    if (std::exchange(claimed, true)) return std::nullopt;
                    return 11;
                },
                .couldNot = [this](std::uint64_t, const std::string& note) { did.push_back("could not: " + note); },
                .settle = [this] { return std::exchange(settled, {}); },
                .tell = [this](const Fix& fix) { told.push_back(fix); }};
    }
    std::vector<std::string> pass(const std::chrono::seconds later = 30s) {
        now += later;
        did.clear();
        watch.pass(now);
        return did;
    }
};
using Did = std::vector<std::string>;

TEST(FixWatch, AnOutageIsOverOnlyOnceTheAddressAnswers) {
    FakeServer s;
    s.troubles = {failed(Code::NetTimeout)};
    s.up = false;
    EXPECT_EQ(s.pass(), Did{}) << "it failed a moment ago";
    EXPECT_EQ(s.pass(60s), Did{"ask"});
    EXPECT_EQ(s.pass(30s), Did{});
    EXPECT_EQ(s.pass(90s), Did{"ask"}) << "two minutes later";
    int asked = 0;
    for (int i = 0; i < 120; ++i) asked += static_cast<int>(s.pass().size());   // an hour
    EXPECT_LE(asked, 8) << "no more often than every ten minutes in the end";
    EXPECT_TRUE(s.told.empty());

    s.up = true;
    EXPECT_EQ(s.pass(10min), (Did{"ask", "sync"}));
    ASSERT_EQ(s.told.size(), 1u);
    EXPECT_EQ(s.told[0].state, Fix::State::Trying);
    EXPECT_TRUE(s.told[0].automatic);
    for (int i = 0; i < 120; ++i) EXPECT_EQ(s.pass(), Did{}) << "once per incident, and no more questions either";
}

TEST(FixWatch, BucketsOfOneProviderShareTheQuestion) {
    FakeServer s;
    s.troubles = {failed(Code::NetTimeout), failed(Code::NetTimeout)};
    s.troubles[1].remote = {.vault_id = 8, .id = 4};
    s.up = false;
    (void)s.pass();
    EXPECT_EQ(s.pass(60s), Did{"ask"});
}

TEST(FixWatch, ItDoesNothingWhenTheCauseIsAnotherOrTheScheduleIsAboutToTry) {
    for (const auto code : {Code::S3AccessDenied, Code::S3SlowDown, Code::S3QuotaExceeded, Code::BudgetRequests, Code::DiskFull, Code::NetCertificate, Code::Unknown}) {
        FakeServer s;
        s.troubles = {failed(code)};
        for (int i = 0; i < 20; ++i) EXPECT_EQ(s.pass(5min), Did{}) << diag::entryOf(code).id;
        EXPECT_TRUE(s.told.empty());
    }
    FakeServer s;
    s.troubles = {failed(Code::ManifestConflict)};
    s.nextSync = 90s;
    EXPECT_EQ(s.pass(), Did{});
    s.nextSync = std::nullopt;
    EXPECT_EQ(s.pass(), Did{}) << "one runs, or none is planned";
    EXPECT_FALSE(s.claimed) << "the incident keeps its one try";
    s.nextSync = 10min;
    EXPECT_EQ(s.pass(), Did{"sync"});
}

TEST(FixWatch, AnOfferedRemedyNeverRunsByItself) {
    FakeServer s;
    Trouble still{.remote = {.vault_id = 7}, .kind = Trouble::Kind::StandsStill, .run_id = 9, .quiet = 3h};
    s.troubles = {failed(Code::S3WrongRegion, "PermanentRedirect", "eu-west-1"), still};
    for (int i = 0; i < 20; ++i) EXPECT_EQ(s.pass(5min), Did{});
    for (const auto* id : {"use_region", "restart_sync"})
        EXPECT_THROW((void)carryOut(s.hands(), *find(id), still, 1, true), std::logic_error) << id;
    EXPECT_EQ(carryOut(s.hands(), *find("restart_sync"), still, 1, false), std::nullopt);
    EXPECT_EQ(s.did, Did{"restart"});
}

TEST(FixWatch, ARefusedSignInSaysSoAndStartsNoSync) {
    FakeServer s;
    s.troubles = {failed(Code::S3ExpiredCredentials)};
    s.troubles[0].key->roles_anywhere = true;
    s.signInError = "AWS refused the certificate.";
    EXPECT_EQ(s.pass(), (Did{"sign in", "could not: AWS refused the certificate"}));
    ASSERT_EQ(s.told.size(), 2u);
    EXPECT_EQ(sentence(s.told[1], "14:03"), "Tried at 14:03 to sign in to AWS again and sync at once. It did not help: AWS refused the certificate.");
    EXPECT_EQ(s.pass(), Did{});

    FakeServer fine;
    fine.troubles = s.troubles;
    EXPECT_EQ(fine.pass(), (Did{"sign in", "sync"}));
}

TEST(FixWatch, TheSwitchesKeepItFromActingAndOfferWhatItNoLongerDoes) {
    FakeServer s;
    s.troubles = {failed(Code::ManifestConflict)};
    const auto offered = [&](const bool tells = true) {
        Ids out;
        for (const auto& f : offers(s.config, s.troubles, [&](auto) { return tells; })) out.emplace_back(f.rule->id);
        return out;
    };
    EXPECT_EQ(offered(), Ids{}) << "the server does it itself";
    s.config.rules.plan_again = false;
    EXPECT_EQ(s.pass(), Did{});
    EXPECT_EQ(offered(), Ids{});
    s.config = {};
    s.config.automatic = false;
    EXPECT_EQ(s.pass(), Did{});
    EXPECT_EQ(offered(), Ids{"plan_again"});
    s.settled = {{.rule = find("plan_again"), .id = 11, .state = Fix::State::Fixed, .automatic = true}};
    EXPECT_EQ(s.pass(), Did{});
    EXPECT_EQ(s.told.size(), 1u) << "what was begun is still told";

    s.config = {};
    s.troubles = {{.remote = {.vault_id = 7}, .kind = Trouble::Kind::StandsStill, .quiet = 2h}};
    EXPECT_EQ(offered(), Ids{"restart_sync"});
    EXPECT_EQ(offered(false), Ids{}) << "its silence means nothing";
}

TEST(FixWords, EveryStateIsASentence) {
    Fix fix{.rule = find("outage_cleared"), .id = 1, .code = Code::NetTimeout, .state = Fix::State::Fixed, .automatic = true};
    EXPECT_EQ(sentence(fix, "14:03"), "Fixed by itself at 14:03: the provider answered again, so the sync ran at once.");
    fix.state = Fix::State::NotHelped;
    EXPECT_EQ(sentence(fix, "14:03"), "Tried at 14:03 to sync at once, as the provider answered again. It did not help.");
    fix.after = diag::failure({.code = Code::S3AccessDenied}, Stage::Upload, "PUT private/taxes.pdf");
    EXPECT_EQ(sentence(fix, "14:03"), "Tried at 14:03 to sync at once, as the provider answered again. It did not help. The next sync stopped "
                                      "for another reason: The bucket refused access.");
    fix = {.rule = find("use_region"), .value = "eu-west-1", .state = Fix::State::Offered};
    EXPECT_EQ(sentence(fix), "AWS says the bucket is in eu-west-1. Its API key has another region.");
    EXPECT_EQ(nlohmann::json(fix).at("button"), "Use region eu-west-1 for this bucket");
    fix.state = Fix::State::Trying;
    fix.by = "anna";
    EXPECT_EQ(sentence(fix, "14:03"), "Trying since 14:03 to use the region eu-west-1.");
    fix.state = Fix::State::Fixed;
    EXPECT_EQ(sentence(fix, "14:03"), "Fixed at 14:03 by anna: the API key now has the region eu-west-1.");
}

TEST(FixBoard, AFindingShowsTheFixesOfItsVaults) {
    const Fix tried{.rule = find("plan_again"), .id = 1, .remote = {.vault_id = 7}, .finding = "system.storage.sync_stalling", .state = Fix::State::NotHelped};
    Fix offer{.rule = find("use_region"), .remote = {.vault_id = 7}, .finding = "system.storage.sync_failing"};
    const std::vector open{tried, offer};
    EXPECT_EQ(of("system.storage.sync_failing", {7, 9}, open).size(), 2u) << "the incident began as a stall";
    EXPECT_EQ(of("system.storage.sync_stalling", {7}, open).size(), 1u);
    EXPECT_TRUE(of("system.storage.sync_failing", {8}, open).empty());
    EXPECT_TRUE(of("system.db.warning", {7}, open).empty());
}

}
