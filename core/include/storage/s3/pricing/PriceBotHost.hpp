#pragma once

#include "storage/s3/pricing/NodePublisherKey.hpp"
#include "storage/s3/pricing/PriceBotSupervisor.hpp"

#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>

// The real PriceBotHost: the executable at kPriceBotExecutable, run as children of the server.
//
// Executable: run only when it, after resolving symlinks, and every directory above it are owned by root and not
// writable by group or others (the preview helpers' rule, preview::derive::Runner::helperTrustProblem), so only root
// can replace what is executed; the canonical path is executed. On macOS it is never run (the price bot ships only as
// a Debian package): probe() answers Missing.
//
// Child setup (fork, then async-signal-safe calls only): setsid (its own process group), PR_SET_PDEATHSIG SIGKILL and
// PR_SET_NO_NEW_PRIVS (platform::child::armChild), default signal dispositions and an empty mask, fds 0=/dev/null,
// 1 and 2 = the server's own (its journal), 3 = the read end of a pipe holding the signing key (`run` only) and nothing
// else, cwd /, execve of [<executable>, "run"|"contract"] with exactly the environment asked for: no shell, nothing
// inherited from the server's environment.
//
// Directories: <backing path>/price-bot (0700) holding state/ and public/ (0700 each), owned by the server's account.
namespace vh::storage::s3::pricing {

struct PriceBotProcessHostOptions {
    std::filesystem::path executable{std::string(kPriceBotExecutable)};
    std::filesystem::path root;  // empty: <backing path>/price-bot
    // false skips the ownership checks (honoured only in paths::testMode: a build-tree binary in the opt-in test).
    bool enforce_trust{true};
    std::chrono::milliseconds contract_timeout{std::chrono::seconds(5)};
    // The node publisher key; empty: loadNodePublisherKey(true).
    std::function<std::shared_ptr<const NodePublisherKey>()> key;
};

class PriceBotProcessHost final : public PriceBotHost {
public:
    explicit PriceBotProcessHost(PriceBotProcessHostOptions options = {});

    [[nodiscard]] PriceBotProbe probe() override;
    [[nodiscard]] std::optional<std::string> runContract(const std::filesystem::path& executable,
                                                         std::string& error) override;
    [[nodiscard]] PriceBotKeyState signingKey() override;
    [[nodiscard]] bool prepareDirectories(std::string& error) override;
    [[nodiscard]] std::optional<long long> spawn(const PriceBotSpawnRequest& request, std::string& error) override;
    void signal(long long pid, int sig) override;
    [[nodiscard]] std::optional<PriceBotExit> reap(long long pid) override;
    [[nodiscard]] std::optional<PriceBotHealth> readHealth() override;
    [[nodiscard]] std::optional<std::string> currentRelease() override;

    // releases/<release>/catalog.bundle.json, at most kPriceCatalogBundleMaxBytes; nullopt with `error` set.
    [[nodiscard]] std::optional<std::string> readPublishedBundle(const std::string& release, std::string& error) const;

    // The key signingKey() loaded (nullptr until it has).
    [[nodiscard]] std::shared_ptr<const NodePublisherKey> loadedKey() const { return key_; }
    // Adopts an already loaded key (the service loads an existing one at start, before any child is needed).
    void adoptKey(std::shared_ptr<const NodePublisherKey> key) { key_ = std::move(key); }

    [[nodiscard]] std::filesystem::path stateDir() const { return root_ / "state"; }
    [[nodiscard]] std::filesystem::path publicDir() const { return root_ / "public"; }

private:
    PriceBotProcessHostOptions options_;
    std::filesystem::path root_;
    std::shared_ptr<const NodePublisherKey> key_;
};

} // namespace vh::storage::s3::pricing
