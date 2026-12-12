// The node's own price source (#547 change 4): PriceBotSupervisor's rules, driven by explicit times and a fake host
// (no processes, no sleeps, no threads), the runtime contract parsers, the node publisher key, the status words and the
// health findings. One opt-in test (VH_TEST_PRICE_BOT_BINARY names a built vaulthalla-price-bot) crosses the real
// boundary: spawn, the key over the pipe, a published release verified under that key, SIGTERM, exit 0.

#include "storage/s3/pricing/NodePublisherKey.hpp"
#include "storage/s3/pricing/PriceBotHost.hpp"
#include "storage/s3/pricing/PriceBotSupervisor.hpp"
#include "storage/s3/pricing/PriceCatalogBundle.hpp"
#include "storage/s3/pricing/PriceCatalogTrust.hpp"
#include "stats/model/DashboardOverview.hpp"

#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/pem.h>

#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>

namespace vh::test_price_bot_supervisor {

namespace pricing = storage::s3::pricing;
using namespace std::chrono_literals;
using Kind = pricing::PriceBotProbe::Kind;

constexpr const char* kContractLine =
    R"({"artifact_format":"1.0","bundle":"1.0","commands":["run","refresh","publish","validate","check-sources",)"
    R"("keygen","contract"],"commit":"0123abcd","contract":1,"sandbox":"landlock+seccomp","version":"0.1.0"})";

const pricing::PriceTime kT0 = *pricing::parsePriceCatalogTime("2026-12-09T12:00:00Z");

class FakeHost final : public pricing::PriceBotHost {
public:
    pricing::PriceBotProbe probeResult{.kind = Kind::Ready, .detail = {}, .path = "/usr/bin/vaulthalla-price-bot",
                                       .identity = {.device = 1, .inode = 100, .size = 4096, .mtime_ns = 1}};
    std::string contractOutput = kContractLine;
    std::optional<std::string> contractError;
    int contractRuns = 0;
    pricing::PriceBotKeyState key{.ok = true, .key_id = std::string(64, 'k'), .error = {}};
    int keyCalls = 0;
    bool directoriesOk = true;
    std::optional<std::string> spawnError;
    std::vector<pricing::PriceBotSpawnRequest> spawns;
    long long nextPid = 100;
    std::vector<std::pair<long long, int>> signals;
    std::map<long long, pricing::PriceBotExit> exits;
    bool exitOnTerm = false;
    std::optional<pricing::PriceBotHealth> health;
    std::optional<std::string> release;

    pricing::PriceBotProbe probe() override { return probeResult; }
    std::optional<std::string> runContract(const std::filesystem::path&, std::string& error) override {
        ++contractRuns;
        if (contractError) {
            error = *contractError;
            return std::nullopt;
        }
        return contractOutput;
    }
    pricing::PriceBotKeyState signingKey() override {
        ++keyCalls;
        return key;
    }
    bool prepareDirectories(std::string& error) override {
        if (!directoriesOk) error = "permission denied";
        return directoriesOk;
    }
    std::optional<long long> spawn(const pricing::PriceBotSpawnRequest& request, std::string& error) override {
        if (spawnError) {
            error = *spawnError;
            return std::nullopt;
        }
        spawns.push_back(request);
        return nextPid++;
    }
    void signal(const long long pid, const int sig) override {
        signals.emplace_back(pid, sig);
        if (sig == SIGKILL) exits[pid] = {.code = std::nullopt, .signal = SIGKILL};
        else if (sig == SIGTERM && exitOnTerm) exits[pid] = {.code = 0, .signal = std::nullopt};
    }
    std::optional<pricing::PriceBotExit> reap(const long long pid) override {
        const auto it = exits.find(pid);
        if (it == exits.end()) return std::nullopt;
        auto exit = it->second;
        exits.erase(it);
        return exit;
    }
    std::optional<pricing::PriceBotHealth> readHealth() override { return health; }
    std::optional<std::string> currentRelease() override { return release; }

    void exitWith(const int code) { exits[spawns.empty() ? 0 : nextPid - 1] = {.code = code, .signal = std::nullopt}; }
    void killedBy(const int sig) { exits[nextPid - 1] = {.code = std::nullopt, .signal = sig}; }
    [[nodiscard]] long long pid() const { return nextPid - 1; }
    [[nodiscard]] int signalsOf(const int sig) const {
        return static_cast<int>(std::ranges::count_if(signals, [sig](const auto& s) { return s.second == sig; }));
    }
    void healthy(const pricing::PriceTime at, const std::string& status = "ok") {
        health = pricing::PriceBotHealth{.pid = pid(), .contract = 1, .status = status, .updated_at = at,
                                         .last_publish_at = at, .version = "0.1.0"};
    }
};

pricing::PriceBotSupervisorPolicy testPolicy() {
    pricing::PriceBotSupervisorPolicy p;
    p.state_dir = "/var/lib/vaulthalla/price-bot/state";
    p.public_dir = "/var/lib/vaulthalla/price-bot/public";
    return p;
}

pricing::PriceBotNeed wanted(std::vector<std::string> providers = {"aws-s3", "backblaze-b2"}) {
    return {.enabled = true, .decided = true, .upstream = true, .providers = std::move(providers)};
}

struct Rig {
    FakeHost host;
    pricing::PriceBotSupervisor sup{host, testPolicy()};
    pricing::PriceTime now = kT0;

    pricing::PriceBotSupervisor::Tick tick(const pricing::PriceBotNeed& need = wanted()) { return sup.tick(need, now); }
    pricing::PriceBotSupervisor::Tick at(const std::chrono::seconds offset, const pricing::PriceBotNeed& need = wanted()) {
        now = kT0 + offset;
        return sup.tick(need, now);
    }
    [[nodiscard]] const std::string& state() const { return sup.status().state; }
};

// ---- the runtime contract -------------------------------------------------------------------------------------------

TEST(PriceBotContract, ParsesTheContractLineAndAcceptsContractOneBundleOneX) {
    std::string error;
    const auto info = pricing::parsePriceBotContract(std::string(kContractLine) + "\n", error);
    ASSERT_TRUE(info) << error;
    EXPECT_EQ(info->contract, 1);
    EXPECT_EQ(info->bundle, "1.0");
    EXPECT_EQ(info->version, "0.1.0");
    EXPECT_EQ(info->commit, "0123abcd");
    EXPECT_EQ(pricing::priceBotContractProblem(*info), "");

    auto later = *info;
    later.bundle = "1.3";
    EXPECT_EQ(pricing::priceBotContractProblem(later), "") << "a minor bundle revision stays readable";
    later.bundle = "2.0";
    EXPECT_NE(pricing::priceBotContractProblem(later).find("bundle schema 2.0"), std::string::npos);
    later = *info;
    later.contract = 2;
    EXPECT_NE(pricing::priceBotContractProblem(later).find("runtime contract 2"), std::string::npos);
    later = *info;
    later.commands = {"contract"};
    EXPECT_NE(pricing::priceBotContractProblem(later), "");

    EXPECT_FALSE(pricing::parsePriceBotContract("vaulthalla-price-bot 0.1.0", error));
    EXPECT_FALSE(pricing::parsePriceBotContract(R"({"contract":"1","bundle":"1.0"})", error));
    const auto noCommit = pricing::parsePriceBotContract(
        R"({"artifact_format":"1.0","bundle":"1.0","commands":["run"],"commit":null,"contract":1,"version":"0.1.0"})",
        error);
    ASSERT_TRUE(noCommit) << error;
    EXPECT_FALSE(noCommit->commit) << "unknown is null, never a value";

    // A price bot that does not confine itself is not run: no sandbox member, or "none".
    EXPECT_EQ(info->sandbox, "landlock+seccomp");
    EXPECT_EQ(noCommit->sandbox, "");
    EXPECT_NE(pricing::priceBotContractProblem(*noCommit).find("does not confine itself"), std::string::npos);
    auto unconfined = *info;
    unconfined.sandbox = "none";
    EXPECT_NE(pricing::priceBotContractProblem(unconfined).find("does not confine itself"), std::string::npos);
}

TEST(PriceBotSupervisor, ABotThatCannotConfineItselfIsRefusedUntilTheExecutableChanges) {
    Rig r;
    (void)r.tick();
    r.host.exitWith(77);
    for (int i = 1; i < 30; ++i) (void)r.at(std::chrono::minutes(i));
    EXPECT_EQ(r.host.spawns.size(), 1u) << "no restart loop on 77";
    EXPECT_EQ(r.state(), "refused");
    EXPECT_EQ(r.sup.status().refusal, "sandbox");
    EXPECT_EQ(r.sup.status().last_exit->code, 77);

    // Another provider set changes nothing: the kernel is the same.
    (void)r.at(31min, wanted({"aws-s3"}));
    (void)r.at(40min, wanted({"aws-s3"}));
    EXPECT_EQ(r.host.spawns.size(), 1u);
    EXPECT_EQ(r.sup.status().refusal, "sandbox");

    // It is a "cannot run" finding, not a configuration one.
    stats::model::DashboardCardSummary card;
    card.severity = "healthy";
    stats::model::addManagedPriceBotFindings(card, r.sup.status());
    ASSERT_EQ(card.warnings.size(), 1u);
    EXPECT_EQ(card.warnings.front().code, "system.pricing.price_bot_unavailable");
}

TEST(PriceBotContract, ParsesHealthJsonAndLeavesUnknownsUnset) {
    const auto health = pricing::parsePriceBotHealth(
        R"({"commit":null,"contract":1,"format":"vaulthalla.price-bot.health.v1","last_publish_at":"2026-12-09T12:30:00Z",)"
        R"("pid":4242,"status":"degraded","updated_at":"2026-12-09T12:31:00Z","version":"0.1.0","future":true})");
    ASSERT_TRUE(health);
    EXPECT_EQ(health->pid, 4242);
    EXPECT_EQ(health->status, "degraded");
    EXPECT_EQ(health->updated_at, pricing::parsePriceCatalogTime("2026-12-09T12:31:00Z"));
    EXPECT_EQ(health->last_publish_at, pricing::parsePriceCatalogTime("2026-12-09T12:30:00Z"));

    const auto starting = pricing::parsePriceBotHealth(R"({"pid":1,"status":"starting","last_publish_at":null})");
    ASSERT_TRUE(starting);
    EXPECT_FALSE(starting->last_publish_at);
    EXPECT_FALSE(starting->updated_at);
    EXPECT_FALSE(pricing::parsePriceBotHealth("not json"));
}

// ---- when it runs ---------------------------------------------------------------------------------------------------

TEST(PriceBotSupervisor, RunsOnlyWhileEnabledDecidedAndNeededAndNeverTwice) {
    Rig r;
    for (const auto& need : {pricing::PriceBotNeed{.enabled = false, .decided = true, .upstream = true, .providers = {"aws-s3"}},
                             pricing::PriceBotNeed{.enabled = true, .decided = false, .upstream = true, .providers = {"aws-s3"}},
                             pricing::PriceBotNeed{.enabled = true, .decided = true, .upstream = false, .providers = {}}}) {
        (void)r.tick(need);
        EXPECT_TRUE(r.host.spawns.empty());
        EXPECT_EQ(r.host.contractRuns, 0) << "an installed executable is not even asked while it is not needed";
        EXPECT_EQ(r.host.keyCalls, 0) << "the key is generated on first need only";
        EXPECT_EQ(r.state(), "not_needed");
        EXPECT_FALSE(r.sup.status().needed);
    }

    (void)r.tick();
    ASSERT_EQ(r.host.spawns.size(), 1u);
    EXPECT_EQ(r.host.contractRuns, 1);
    EXPECT_EQ(r.host.spawns[0].executable, "/usr/bin/vaulthalla-price-bot");
    const std::vector<std::pair<std::string, std::string>> env{
        {"PRICE_BOT_STATE_DIR", "/var/lib/vaulthalla/price-bot/state"},
        {"PRICE_BOT_PUBLIC_DIR", "/var/lib/vaulthalla/price-bot/public"},
        {"PRICE_BOT_PROVIDERS", "aws-s3,backblaze-b2"},
        {"PRICE_BOT_REFRESH_INTERVAL", "24h"},
        {"PRICE_BOT_SIGNING_PRIVATE_KEY_FD", "3"}};
    EXPECT_EQ(r.host.spawns[0].environment, env) << "only the contract's variables, only this node's providers";
    EXPECT_EQ(r.state(), "starting");
    EXPECT_EQ(r.sup.status().pid, 100);
    EXPECT_EQ(r.sup.status().version, "0.1.0");
    EXPECT_EQ(r.sup.status().contract, 1);

    for (int i = 1; i <= 5; ++i) (void)r.at(std::chrono::seconds(2 * i));
    EXPECT_EQ(r.host.spawns.size(), 1u) << "never two children";
    EXPECT_EQ(r.host.contractRuns, 1) << "the contract is checked once per executable identity";

    r.host.healthy(r.now);
    (void)r.at(12s);
    EXPECT_EQ(r.state(), "running");
    EXPECT_EQ(r.sup.status().health_status, "ok");
    EXPECT_EQ(r.sup.status().last_publish_at, kT0 + 10s);
}

TEST(PriceBotSupervisor, StandbyStopsOneChildAndTakesOverWithoutCrashBackoff) {
    Rig r;
    r.host.exitOnTerm = true;
    (void)r.tick();
    r.host.healthy(r.now);
    (void)r.at(2s);
    auto standby = wanted();
    standby.standby = true;
    (void)r.at(4s, standby);
    (void)r.at(6s, standby);
    EXPECT_EQ(r.state(), "standby");
    EXPECT_FALSE(pricing::managedPriceBotFailing(r.sup.status()));
    EXPECT_FALSE(r.sup.status().pid);
    EXPECT_EQ(r.host.spawns.size(), 1u);
    (void)r.at(96s);
    EXPECT_EQ(r.host.spawns.size(), 2u);
    EXPECT_EQ(r.state(), "starting");
    EXPECT_EQ(r.sup.status().consecutive_crashes, 0u);
}

TEST(PriceBotSupervisor, ReportsNotInstalledAndUntrustedWithoutRunningAnything) {
    Rig r;
    r.host.probeResult = {.kind = Kind::Missing, .detail = "vaulthalla-price-bot is not installed", .path = {}, .identity = {}};
    (void)r.tick();
    EXPECT_EQ(r.state(), "not_installed");
    EXPECT_EQ(r.sup.status().reason, "vaulthalla-price-bot is not installed");
    EXPECT_TRUE(r.host.spawns.empty());
    EXPECT_EQ(r.host.contractRuns, 0);

    r.host.probeResult = {.kind = Kind::Untrusted, .detail = "/usr/bin/vaulthalla-price-bot is writable by group or others",
                          .path = {}, .identity = {}};
    (void)r.at(2s);
    EXPECT_EQ(r.state(), "refused");
    EXPECT_EQ(r.sup.status().refusal, "untrusted");
    EXPECT_TRUE(r.host.spawns.empty());
    EXPECT_EQ(r.host.contractRuns, 0) << "an untrusted executable is never executed, not even for its contract";

    pricing::PriceBotSupervisor mac{r.host, testPolicy(), /*supported=*/false};
    (void)mac.tick(wanted(), kT0);
    EXPECT_EQ(mac.status().state, "not_installed");
    EXPECT_FALSE(mac.status().supported);
}

TEST(PriceBotSupervisor, AnIncompatibleContractIsRefusedOncePerExecutable) {
    for (const auto& output : {std::string(R"({"artifact_format":"2.0","bundle":"2.0","commands":["run"],"commit":null,"contract":2,"version":"1.0.0"})"),
                               std::string("vaulthalla-price-bot 0.0.1")}) {
        Rig r;
        r.host.contractOutput = output;
        for (int i = 0; i < 5; ++i) (void)r.at(std::chrono::seconds(2 * i));
        EXPECT_TRUE(r.host.spawns.empty()) << output;
        EXPECT_EQ(r.host.contractRuns, 1) << "no loop";
        EXPECT_EQ(r.state(), "refused");
        EXPECT_EQ(r.sup.status().refusal, "contract");
        EXPECT_EQ(r.host.keyCalls, 0);

        // A new executable (an upgrade) is checked again, and runs when it is compatible.
        r.host.contractOutput = kContractLine;
        r.host.probeResult.identity.inode = 101;
        (void)r.at(20s);
        EXPECT_EQ(r.host.spawns.size(), 1u);
        EXPECT_EQ(r.host.contractRuns, 2);
    }
}

TEST(PriceBotSupervisor, AContractCommandThatFailsIsRetriedLater) {
    Rig r;
    r.host.contractError = "it did not answer within 5000 ms";
    (void)r.tick();
    EXPECT_EQ(r.state(), "refused");
    EXPECT_NE(r.sup.status().reason.find("did not answer"), std::string::npos);
    (void)r.at(5min);
    EXPECT_EQ(r.host.contractRuns, 1);
    r.host.contractError.reset();
    (void)r.at(10min);
    EXPECT_EQ(r.host.contractRuns, 2);
    EXPECT_EQ(r.host.spawns.size(), 1u);
}

TEST(PriceBotSupervisor, AKeyThatCannotBeReadIsReportedAndRetriedNeverReplaced) {
    Rig r;
    r.host.key = {.ok = false, .key_id = {}, .error = "the TPM refused to unseal it"};
    (void)r.tick();
    EXPECT_TRUE(r.host.spawns.empty());
    EXPECT_EQ(r.state(), "refused");
    EXPECT_EQ(r.sup.status().refusal, "key");
    EXPECT_NE(r.sup.status().reason.find("never replaced"), std::string::npos);
    (void)r.at(5min);
    EXPECT_EQ(r.host.keyCalls, 1);
    r.host.key = {.ok = true, .key_id = std::string(64, 'k'), .error = {}};
    (void)r.at(10min);
    EXPECT_EQ(r.host.spawns.size(), 1u);
}

// ---- exits ----------------------------------------------------------------------------------------------------------

TEST(PriceBotSupervisor, ACrashRestartsAfterADoublingCappedBackoffThatAHealthyRunResets) {
    Rig r;
    (void)r.tick();
    r.host.exitWith(1);
    auto t = r.at(1s);
    EXPECT_EQ(r.state(), "backing_off");
    EXPECT_NE(r.sup.status().reason.find("crashed (exit 1)"), std::string::npos);
    EXPECT_EQ(r.sup.status().next_start_at, kT0 + 6s);
    EXPECT_EQ(t.next, kT0 + 3s) << "polls at its usual pace while waiting";
    (void)r.at(5s);
    EXPECT_EQ(r.host.spawns.size(), 1u);
    (void)r.at(6s);
    ASSERT_EQ(r.host.spawns.size(), 2u);

    // Doubling: 10 s, then 20 s; a signal is a crash too.
    r.host.killedBy(SIGSEGV);
    (void)r.at(7s);
    EXPECT_EQ(r.sup.status().next_start_at, kT0 + 17s);
    EXPECT_EQ(r.sup.status().consecutive_crashes, 2u);
    EXPECT_FALSE(r.sup.status().crash_finding);
    (void)r.at(17s);
    r.host.exitWith(134);
    (void)r.at(18s);
    EXPECT_EQ(r.sup.status().next_start_at, kT0 + 38s);
    EXPECT_TRUE(r.sup.status().crash_finding) << "three in a row";

    // The cap: 10 minutes.
    auto offset = 38s;
    for (int i = 0; i < 10; ++i) {
        (void)r.at(offset);
        r.host.exitWith(1);
        (void)r.at(offset + 1s);
        ASSERT_TRUE(r.sup.status().next_start_at);
        offset = std::chrono::duration_cast<std::chrono::seconds>(*r.sup.status().next_start_at - kT0);
    }
    (void)r.at(offset);
    r.host.exitWith(1);
    (void)r.at(offset + 1s);
    EXPECT_EQ(*r.sup.status().next_start_at - (kT0 + offset + 1s), 10min);

    // A healthy run of 10 minutes resets it.
    (void)r.at(offset + 11min);
    const auto started = offset + 11min;
    r.host.healthy(kT0 + started + 1min);
    (void)r.at(started + 1min);
    EXPECT_EQ(r.state(), "running");
    (void)r.at(started + 11min);
    EXPECT_EQ(r.sup.status().consecutive_crashes, 0u);
    EXPECT_FALSE(r.sup.status().crash_finding);
    r.host.exitWith(1);
    (void)r.at(started + 12min);
    EXPECT_EQ(*r.sup.status().next_start_at - (kT0 + started + 12min), 5s);
}

TEST(PriceBotSupervisor, UsageAndConfigurationExitsAreNotRestartedUntilSomethingChanges) {
    for (const int code : {64, 78}) {
        Rig r;
        (void)r.tick();
        r.host.exitWith(code);
        for (int i = 1; i < 30; ++i) (void)r.at(std::chrono::minutes(i));
        EXPECT_EQ(r.host.spawns.size(), 1u) << "no restart loop on " << code;
        EXPECT_EQ(r.state(), "refused");
        EXPECT_EQ(r.sup.status().refusal, code == 78 ? "configuration" : "usage");
        EXPECT_EQ(r.sup.status().last_exit->code, code);
        EXPECT_FALSE(r.sup.status().last_exit_requested);

        // A changed configuration (here the provider set) is tried again.
        (void)r.at(31min, wanted({"aws-s3"}));
        EXPECT_EQ(r.host.spawns.size(), 2u);
        r.host.exitWith(code);
        (void)r.at(32min, wanted({"aws-s3"}));
        (void)r.at(40min, wanted({"aws-s3"}));
        EXPECT_EQ(r.host.spawns.size(), 2u);
        // So is a replaced executable.
        r.host.probeResult.identity.mtime_ns = 2;
        (void)r.at(41min, wanted({"aws-s3"}));
        EXPECT_EQ(r.host.spawns.size(), 3u);
    }
}

TEST(PriceBotSupervisor, LockHeldBacksOffForMinutesAndIsNotACrash) {
    Rig r;
    (void)r.tick();
    r.host.exitWith(75);
    (void)r.at(1s);
    EXPECT_EQ(r.state(), "backing_off");
    EXPECT_NE(r.sup.status().reason.find("lock"), std::string::npos);
    EXPECT_EQ(r.sup.status().consecutive_crashes, 0u);
    EXPECT_EQ(r.sup.status().next_start_at, kT0 + 1s + 5min);
    (void)r.at(4min);
    EXPECT_EQ(r.host.spawns.size(), 1u);
    (void)r.at(5min + 1s);
    EXPECT_EQ(r.host.spawns.size(), 2u);
}

TEST(PriceBotSupervisor, AnExitZeroTheServerDidNotAskForRestartsWithBackoff) {
    Rig r;
    (void)r.tick();
    r.host.exitWith(0);
    (void)r.at(1s);
    EXPECT_EQ(r.state(), "backing_off");
    EXPECT_NE(r.sup.status().reason.find("on its own"), std::string::npos);
    EXPECT_EQ(r.sup.status().consecutive_crashes, 1u);
    (void)r.at(6s);
    EXPECT_EQ(r.host.spawns.size(), 2u);
}

TEST(PriceBotSupervisor, AHungChildIsTerminatedThenKilledThenTreatedAsACrash) {
    Rig r;
    (void)r.tick();
    r.host.healthy(kT0 + 1min);
    (void)r.at(1min);
    EXPECT_EQ(r.state(), "running");

    // Interval (24 h) + 3 h after its last update: not yet, then hung.
    (void)r.at(1min + 27h);
    EXPECT_EQ(r.host.signalsOf(SIGTERM), 0);
    (void)r.at(1min + 27h + 1s);
    EXPECT_EQ(r.host.signalsOf(SIGTERM), 1);
    (void)r.at(1min + 27h + 5s);
    EXPECT_EQ(r.host.signalsOf(SIGKILL), 0);
    (void)r.at(1min + 27h + 11s);
    EXPECT_EQ(r.host.signalsOf(SIGKILL), 1);
    (void)r.at(1min + 27h + 12s);
    EXPECT_EQ(r.state(), "backing_off");
    EXPECT_NE(r.sup.status().reason.find("stopped answering"), std::string::npos);
    EXPECT_EQ(r.sup.status().consecutive_crashes, 1u);
    EXPECT_FALSE(r.sup.status().last_exit_requested);
}

TEST(PriceBotSupervisor, AHealthFileFromAnotherProcessDoesNotKeepAChildAlive) {
    Rig r;
    (void)r.tick();
    // Left by an earlier process: fresh, but not this child's pid.
    r.host.health = pricing::PriceBotHealth{.pid = 7, .contract = 1, .status = "ok", .updated_at = kT0 + 26h,
                                            .last_publish_at = kT0, .version = "0.1.0"};
    (void)r.at(26h);
    EXPECT_EQ(r.state(), "starting") << "its own health.json says nothing yet";
    EXPECT_FALSE(r.sup.status().health_status.size());
    (void)r.at(27h + 1s);
    EXPECT_EQ(r.host.signalsOf(SIGTERM), 1) << "never answered since it started";
}

TEST(PriceBotSupervisor, ShutdownTerminatesWaitsTheGraceThenKills) {
    Rig r;
    (void)r.tick();
    r.sup.beginShutdown(r.now);
    EXPECT_EQ(r.host.signalsOf(SIGTERM), 1);
    EXPECT_FALSE(r.sup.finished());
    auto t = r.at(5s);
    EXPECT_EQ(r.host.signalsOf(SIGKILL), 0);
    EXPECT_EQ(t.next, kT0 + 7s);
    t = r.at(9s);
    EXPECT_EQ(t.next, kT0 + 10s) << "wakes for the kill";
    (void)r.at(10s);
    EXPECT_EQ(r.host.signalsOf(SIGKILL), 1);
    (void)r.at(11s);
    EXPECT_TRUE(r.sup.finished());
    EXPECT_TRUE(r.host.spawns.size() == 1u) << "nothing starts during shutdown";

    Rig graceful;
    graceful.host.exitOnTerm = true;
    (void)graceful.tick();
    graceful.sup.beginShutdown(graceful.now);
    (void)graceful.at(1s);
    EXPECT_TRUE(graceful.sup.finished());
    EXPECT_EQ(graceful.host.signalsOf(SIGKILL), 0);
    EXPECT_EQ(graceful.sup.status().last_exit->code, 0);
    EXPECT_TRUE(graceful.sup.status().last_exit_requested);
}

// ---- changes while it runs ------------------------------------------------------------------------------------------

TEST(PriceBotSupervisor, ACompatibleReplacementRestartsTheChildGracefully) {
    Rig r;
    r.host.exitOnTerm = true;
    (void)r.tick();
    r.host.probeResult.identity = {.device = 1, .inode = 200, .size = 5000, .mtime_ns = 9};
    r.host.contractOutput =
        R"({"artifact_format":"1.0","bundle":"1.1","commands":["run","contract"],"commit":null,"contract":1,)"
        R"("sandbox":"landlock+seccomp","version":"0.2.0"})";
    (void)r.at(2s);
    EXPECT_EQ(r.host.signalsOf(SIGTERM), 1);
    EXPECT_EQ(r.host.contractRuns, 2);
    (void)r.at(4s);
    ASSERT_EQ(r.host.spawns.size(), 2u) << "started again at once: the server asked for that stop";
    EXPECT_TRUE(r.sup.status().last_exit_requested);
    EXPECT_EQ(r.sup.status().consecutive_crashes, 0u);
    EXPECT_EQ(r.sup.status().version, "0.2.0");
    EXPECT_EQ(r.sup.status().bundle, "1.1");
}

TEST(PriceBotSupervisor, AnIncompatibleReplacementKeepsTheRunningChildAndNeverLoops) {
    Rig r;
    (void)r.tick();
    r.host.probeResult.identity.inode = 300;
    r.host.contractOutput =
        R"({"artifact_format":"2.0","bundle":"2.0","commands":["run"],"commit":null,"contract":2,"version":"2.0.0"})";
    for (int i = 1; i <= 10; ++i) (void)r.at(std::chrono::seconds(2 * i));
    EXPECT_EQ(r.host.signalsOf(SIGTERM), 0) << "the running price bot is kept";
    EXPECT_EQ(r.host.contractRuns, 2) << "checked once";
    EXPECT_NE(r.sup.status().upgrade_refused.find("runtime contract 2"), std::string::npos);
    EXPECT_EQ(r.sup.status().version, "0.1.0") << "the running child's version";

    // When it ends, the replacement is not started.
    r.host.exitWith(1);
    for (int i = 0; i < 10; ++i) (void)r.at(1min + std::chrono::minutes(i));
    EXPECT_EQ(r.host.spawns.size(), 1u);
    EXPECT_EQ(r.state(), "refused");
    EXPECT_EQ(r.sup.status().refusal, "contract");
}

TEST(PriceBotSupervisor, AChangedProviderSetRestartsTheChildWithOnlyTheNewProviders) {
    Rig r;
    r.host.exitOnTerm = true;
    (void)r.tick(wanted({"aws-s3"}));
    (void)r.at(2s, wanted({"aws-s3"}));
    EXPECT_EQ(r.host.signalsOf(SIGTERM), 0);
    (void)r.at(4s, wanted({"aws-s3", "cloudflare-r2"}));
    EXPECT_EQ(r.host.signalsOf(SIGTERM), 1);
    (void)r.at(6s, wanted({"aws-s3", "cloudflare-r2"}));
    ASSERT_EQ(r.host.spawns.size(), 2u);
    EXPECT_EQ(r.host.spawns[1].environment[2], (std::pair<std::string, std::string>{"PRICE_BOT_PROVIDERS",
                                                                                    "aws-s3,cloudflare-r2"}));
}

TEST(PriceBotSupervisor, DisablingStopsTheChildAndKeepsItStoppedThroughUpgrades) {
    Rig r;
    r.host.exitOnTerm = true;
    (void)r.tick();
    const pricing::PriceBotNeed off{.enabled = false, .decided = true, .upstream = true, .providers = {"aws-s3"}};
    (void)r.at(2s, off);
    EXPECT_EQ(r.host.signalsOf(SIGTERM), 1);
    (void)r.at(4s, off);
    EXPECT_TRUE(r.sup.finished());
    EXPECT_EQ(r.state(), "not_needed");

    // An upgrade while off starts nothing and runs nothing.
    r.host.probeResult.identity.inode = 400;
    for (int i = 3; i < 20; ++i) (void)r.at(std::chrono::seconds(2 * i), off);
    EXPECT_EQ(r.host.spawns.size(), 1u);
    EXPECT_EQ(r.host.contractRuns, 1);
    r.host.release = "20261209T120000Z";
    EXPECT_FALSE(r.at(60s, off).publish) << "nothing is consumed while pricing is off";

    // Undecided or no upstream: the same.
    const pricing::PriceBotNeed undecided{.enabled = true, .decided = false, .upstream = true, .providers = {"aws-s3"}};
    (void)r.at(62s, undecided);
    EXPECT_EQ(r.host.spawns.size(), 1u);
}

TEST(PriceBotSupervisor, EachPublishedReleaseIsOfferedOnce) {
    Rig r;
    EXPECT_FALSE(r.tick().publish) << "nothing published yet";
    r.host.release = "20261209T120000Z";
    auto t = r.at(2s);
    ASSERT_TRUE(t.publish);
    EXPECT_EQ(*t.publish, "20261209T120000Z");
    r.sup.consumed(*t.publish, "");
    EXPECT_FALSE(r.at(4s).publish);
    r.host.release = "20261210T120000Z";
    t = r.at(6s);
    ASSERT_TRUE(t.publish);
    r.sup.consumed(*t.publish, "Ed25519 signature verification failed");
    EXPECT_EQ(r.sup.status().publish_error, "");
    (void)r.at(8s);
    EXPECT_EQ(r.sup.status().publish_error, "Ed25519 signature verification failed");
    EXPECT_FALSE(r.at(10s).publish) << "a refused release is not retried in a loop";
}

TEST(PriceBotSupervisor, ASpawnFailureIsACrash) {
    Rig r;
    r.host.spawnError = "exec /usr/bin/vaulthalla-price-bot: Permission denied";
    (void)r.tick();
    EXPECT_EQ(r.state(), "backing_off");
    EXPECT_NE(r.sup.status().reason.find("Permission denied"), std::string::npos);
    r.host.spawnError.reset();
    r.host.directoriesOk = false;
    (void)r.at(5s);
    EXPECT_NE(r.sup.status().reason.find("directories"), std::string::npos);
    EXPECT_EQ(r.sup.status().consecutive_crashes, 2u);
    EXPECT_TRUE(r.host.spawns.empty());
}

// ---- status words and findings --------------------------------------------------------------------------------------

TEST(PriceBotStatus, FailingAndUnavailableReasonsFollowTheState) {
    pricing::ManagedPriceBotStatus s;
    s.state = "running";
    s.health_status = "ok";
    EXPECT_FALSE(pricing::managedPriceBotFailing(s));
    s.health_status = "failing";
    EXPECT_TRUE(pricing::managedPriceBotFailing(s));
    EXPECT_NE(pricing::managedPriceBotUnavailableReason(s).find("latest cycle"), std::string::npos);
    for (const auto* state : {"not_installed", "refused", "backing_off", "not_needed"}) {
        s.state = state;
        s.health_status.clear();
        EXPECT_TRUE(pricing::managedPriceBotFailing(s)) << state;
    }
    s.state = "not_installed";
    EXPECT_NE(pricing::managedPriceBotUnavailableReason(s).find("vaulthalla-price-bot package"), std::string::npos);
    s.supported = false;
    EXPECT_NE(pricing::managedPriceBotUnavailableReason(s).find("does not run on this platform"), std::string::npos);
    s.state = "starting";
    EXPECT_NE(pricing::managedPriceBotUnavailableReason(s).find("not published"), std::string::npos);
    EXPECT_EQ(pricing::describePriceBotExit({.code = 78, .signal = std::nullopt}), "exit 78");
    EXPECT_EQ(pricing::describePriceBotExit({.code = std::nullopt, .signal = SIGKILL}).rfind("signal 9", 0), 0u);
}

std::vector<std::string> findingCodes(const pricing::ManagedPriceBotStatus& bot) {
    stats::model::DashboardCardSummary card;
    card.severity = "healthy";
    stats::model::addManagedPriceBotFindings(card, bot);
    std::vector<std::string> codes;
    for (const auto& w : card.warnings) codes.push_back(w.code);
    if (!codes.empty()) {
        EXPECT_EQ(card.severity, "warning");
    }
    return codes;
}

TEST(PriceBotStatus, HealthFindingsOnlyWhileNeededAndWhereItRuns) {
    pricing::ManagedPriceBotStatus bot;
    bot.state = "not_installed";
    EXPECT_TRUE(findingCodes(bot).empty()) << "not needed";
    bot.needed = true;
    EXPECT_EQ(findingCodes(bot), std::vector<std::string>{"system.pricing.price_bot_unavailable"});
    bot.supported = false;
    EXPECT_TRUE(findingCodes(bot).empty()) << "nothing to install on macOS";
    bot.supported = true;

    bot.state = "refused";
    bot.refusal = "contract";
    EXPECT_EQ(findingCodes(bot), std::vector<std::string>{"system.pricing.price_bot_unavailable"});
    bot.refusal = "configuration";
    EXPECT_EQ(findingCodes(bot), std::vector<std::string>{"system.pricing.price_bot_config_refused"});

    bot.state = "backing_off";
    bot.refusal.clear();
    EXPECT_TRUE(findingCodes(bot).empty()) << "one crash is not yet a finding";
    bot.crash_finding = true;
    bot.consecutive_crashes = 3;
    EXPECT_EQ(findingCodes(bot), std::vector<std::string>{"system.pricing.price_bot_crashing"});

    bot = {};
    bot.needed = true;
    bot.state = "running";
    EXPECT_TRUE(findingCodes(bot).empty());
    bot.upgrade_refused = "the replaced executable cannot run: it implements runtime contract 2";
    EXPECT_EQ(findingCodes(bot), std::vector<std::string>{"system.pricing.price_bot_unavailable"});
}

// ---- the node publisher key -----------------------------------------------------------------------------------------

TEST(NodePublisherKey, ThePrivatePemSignsWhatThePublicHalfVerifies) {
    const auto seed = pricing::NodePublisherKey::generateSeed();
    ASSERT_EQ(seed.size(), 32u);
    const auto key = pricing::NodePublisherKey::fromSeed(seed.bytes());
    EXPECT_EQ(key->keyId(), pricing::priceKeyId(key->publicPem()));
    EXPECT_EQ(key->keyId().size(), 64u);
    EXPECT_EQ(pricing::NodePublisherKey::fromSeed(seed.bytes())->keyId(), key->keyId()) << "the same key every time";
    EXPECT_NE(pricing::NodePublisherKey::fromSeed(pricing::NodePublisherKey::generateSeed().bytes())->keyId(), key->keyId());

    const auto pem = key->privatePem();
    const std::string text(reinterpret_cast<const char*>(pem.bytes().data()), pem.size());
    EXPECT_EQ(text.rfind("-----BEGIN PRIVATE KEY-----", 0), 0u) << "unencrypted PKCS#8, as the contract asks";
    BIO* bio = BIO_new_mem_buf(text.data(), static_cast<int>(text.size()));
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    ASSERT_TRUE(pkey);
    EXPECT_EQ(EVP_PKEY_id(pkey), EVP_PKEY_ED25519);
    const std::string payload = R"({"catalog_version":"20261209T120000Z"})";
    std::size_t len = 0;
    std::vector<unsigned char> sig;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    ASSERT_EQ(EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, pkey), 1);
    ASSERT_EQ(EVP_DigestSign(ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(payload.data()), payload.size()), 1);
    sig.resize(len);
    ASSERT_EQ(EVP_DigestSign(ctx, sig.data(), &len, reinterpret_cast<const unsigned char*>(payload.data()), payload.size()), 1);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    std::string b64(EVP_ENCODE_LENGTH(len), '\0');
    b64.resize(static_cast<std::size_t>(EVP_EncodeBlock(reinterpret_cast<unsigned char*>(b64.data()), sig.data(),
                                                        static_cast<int>(len))));
    std::string error;
    EXPECT_TRUE(pricing::verifyPriceArtifact(key->trust(), payload, b64, error)) << error;
    EXPECT_EQ(key->trust().origin, "node publisher key");

    const std::vector<uint8_t> shortSeed(31, 1);
    EXPECT_THROW((void)pricing::NodePublisherKey::fromSeed(shortSeed), std::runtime_error);
}

// ---- the real boundary (opt-in) -------------------------------------------------------------------------------------

std::string readAll(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream out;
    out << in.rdbuf();
    return out.str();
}

// VH_TEST_PRICE_BOT_BINARY=<a built vaulthalla-price-bot>: spawn it as the server does, with the key on the pipe and
// only manual providers (nothing is fetched), wait for its first release, verify that release under the key, then stop
// it with SIGTERM and see it exit 0. Real waits, bounded (about 0.2 s); skipped otherwise. Run the test binary
// directly (bin/tests/run_unit.sh clears the environment):
//   VH_TEST_PRICE_BOT_BINARY=/path/to/vaulthalla-price-bot build/core/vh_unit_tests --gtest_filter='PriceBotRealBoundary*'
// (build one: git clone https://github.com/valkyrianlabs/vaulthalla-price-bot && meson setup build && meson compile -C build)
TEST(PriceBotRealBoundary, SpawnKeyOverThePipePublishVerifySigtermExitZero) {
    const char* binary = std::getenv("VH_TEST_PRICE_BOT_BINARY");
    if (!binary || !*binary) GTEST_SKIP() << "set VH_TEST_PRICE_BOT_BINARY to a built vaulthalla-price-bot";

    static std::atomic<unsigned> n{0};
    const auto root = std::filesystem::temp_directory_path() /
                      ("vh-price-bot-real-" + std::to_string(::getpid()) + "-" + std::to_string(n.fetch_add(1)));
    std::filesystem::remove_all(root);
    const auto key = pricing::NodePublisherKey::fromSeed(pricing::NodePublisherKey::generateSeed().bytes());
    pricing::PriceBotProcessHost host({.executable = binary, .root = root / "price-bot", .enforce_trust = false,
                                       .contract_timeout = std::chrono::seconds(5), .key = [key] { return key; }});
    pricing::PriceBotSupervisorPolicy policy;
    policy.state_dir = host.stateDir();
    policy.public_dir = host.publicDir();
    pricing::PriceBotSupervisor sup(host, policy);
    const auto need = wanted({"minio"});

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    std::optional<std::string> release;
    while (std::chrono::steady_clock::now() < deadline) {
        const auto t = sup.tick(need, std::chrono::system_clock::now());
        ASSERT_NE(sup.status().state, "refused") << sup.status().reason;
        ASSERT_NE(sup.status().state, "backing_off") << sup.status().reason;
        if (t.publish) {
            release = t.publish;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    ASSERT_TRUE(release) << "no release published within 60 s";
    EXPECT_EQ(sup.status().version.empty(), false);
    EXPECT_EQ(sup.status().contract, 1);
    EXPECT_EQ((std::filesystem::status(host.stateDir()).permissions() & std::filesystem::perms::all),
              std::filesystem::perms::owner_all);

    std::string error;
    const auto bundle = host.readPublishedBundle(*release, error);
    ASSERT_TRUE(bundle) << error;
    const auto catalog = pricing::verifyPriceCatalogFiles(pricing::unpackPriceCatalogBundle(*bundle), key->trust());
    EXPECT_EQ(catalog.publisher_id, key->keyId()) << "signed with the key passed over the pipe";
    EXPECT_EQ(pricing::priceKeyId(readAll(host.publicDir() / "releases" / *release / "public-key.pem")), key->keyId());

    sup.beginShutdown(std::chrono::system_clock::now());
    const auto stopBy = std::chrono::steady_clock::now() + std::chrono::seconds(12);
    while (!sup.finished() && std::chrono::steady_clock::now() < stopBy) {
        (void)sup.tick(need, std::chrono::system_clock::now());
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ASSERT_TRUE(sup.finished());
    ASSERT_TRUE(sup.status().last_exit);
    EXPECT_EQ(sup.status().last_exit->code, 0) << pricing::describePriceBotExit(*sup.status().last_exit);
    EXPECT_TRUE(sup.status().last_exit_requested);
    std::filesystem::remove_all(root);
}

} // namespace vh::test_price_bot_supervisor
