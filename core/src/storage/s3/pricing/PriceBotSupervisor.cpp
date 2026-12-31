#include "storage/s3/pricing/PriceBotSupervisor.hpp"
#include "json/Bounded.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <csignal>
#include <cstring>
#include <mutex>
#include <utility>

namespace vh::storage::s3::pricing {

// Named, not anonymous: the unity build joins this file with the rest of pricing.
namespace price_bot_supervisor_detail {

std::string firstLine(const std::string_view text) {
    auto line = text.substr(0, text.find('\n'));
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.remove_suffix(1);
    return std::string(line);
}

std::optional<std::string> stringMember(const nlohmann::json& doc, const char* key) {
    const auto it = doc.find(key);
    if (it == doc.end() || !it->is_string()) return std::nullopt;
    return it->get<std::string>();
}

std::optional<long long> integerMember(const nlohmann::json& doc, const char* key) {
    const auto it = doc.find(key);
    if (it == doc.end() || !it->is_number_integer()) return std::nullopt;
    return it->get<long long>();
}

std::string formatInterval(const std::chrono::seconds interval) {
    const auto s = interval.count();
    if (s > 0 && s % 3600 == 0) return std::to_string(s / 3600) + "h";
    if (s > 0 && s % 60 == 0) return std::to_string(s / 60) + "m";
    return std::to_string(s);
}

std::mutex gStatusMutex;

ManagedPriceBotStatus& statusSlot() {
    static ManagedPriceBotStatus status = [] {
        ManagedPriceBotStatus s;
#if defined(__APPLE__)
        s.supported = false;
#endif
        return s;
    }();
    return status;
}

} // namespace price_bot_supervisor_detail

std::optional<PriceBotContractInfo> parsePriceBotContract(const std::string_view line, std::string& error) {
    namespace d = price_bot_supervisor_detail;
    const auto doc = vh::bounded_json::tryParse(d::firstLine(line));
    if (doc.is_discarded() || !doc.is_object()) {
        error = "not one JSON object";
        return std::nullopt;
    }
    PriceBotContractInfo info;
    const auto contract = d::integerMember(doc, "contract");
    const auto bundle = d::stringMember(doc, "bundle");
    const auto format = d::stringMember(doc, "artifact_format");
    const auto version = d::stringMember(doc, "version");
    if (!contract || !bundle || !format || !version) {
        error = "contract, bundle, artifact_format or version is missing";
        return std::nullopt;
    }
    if (*contract < 0 || *contract > 1000000) {
        error = "contract is out of range";
        return std::nullopt;
    }
    info.contract = static_cast<int>(*contract);
    info.bundle = *bundle;
    info.artifact_format = *format;
    info.version = *version;
    info.sandbox = d::stringMember(doc, "sandbox").value_or("");
    if (const auto commit = doc.find("commit"); commit != doc.end() && commit->is_string())
        info.commit = commit->get<std::string>();
    if (const auto commands = doc.find("commands"); commands != doc.end() && commands->is_array())
        for (const auto& command : *commands)
            if (command.is_string()) info.commands.push_back(command.get<std::string>());
    return info;
}

std::string priceBotContractProblem(const PriceBotContractInfo& info) {
    if (info.contract != kPriceBotContractVersion)
        return "it implements runtime contract " + std::to_string(info.contract) + "; this server implements contract " +
               std::to_string(kPriceBotContractVersion);
    if (info.bundle != "1" && !info.bundle.starts_with("1."))
        return "its catalog bundle schema " + info.bundle + " is not 1.x";
    if (std::ranges::find(info.commands, "run") == info.commands.end()) return "it has no run command";
    if (info.sandbox.empty() || info.sandbox == "none")
        return "it does not confine itself (its contract names no sandbox): this server runs only a price bot that "
               "sandboxes its own process";
    return {};
}

std::optional<PriceBotHealth> parsePriceBotHealth(const std::string_view json) {
    namespace d = price_bot_supervisor_detail;
    const auto doc = vh::bounded_json::tryParse(json);
    if (doc.is_discarded() || !doc.is_object()) return std::nullopt;
    PriceBotHealth health;
    health.pid = d::integerMember(doc, "pid");
    if (const auto contract = d::integerMember(doc, "contract"); contract && *contract >= 0 && *contract <= 1000000)
        health.contract = static_cast<int>(*contract);
    health.status = d::stringMember(doc, "status").value_or("");
    if (const auto at = d::stringMember(doc, "updated_at")) health.updated_at = parsePriceCatalogTime(*at);
    if (const auto at = d::stringMember(doc, "last_publish_at")) health.last_publish_at = parsePriceCatalogTime(*at);
    health.version = d::stringMember(doc, "version").value_or("");
    return health;
}

std::string describePriceBotExit(const PriceBotExit& exit) {
    if (exit.signal) {
        const char* name = ::strsignal(*exit.signal);
        return "signal " + std::to_string(*exit.signal) + (name ? std::string(" (") + name + ")" : std::string{});
    }
    if (exit.code) return "exit " + std::to_string(*exit.code);
    return "an unknown status";
}

bool managedPriceBotFailing(const ManagedPriceBotStatus& status) {
    if (status.state == "standby") return false;
    if (status.state != "running" && status.state != "starting") return true;
    return status.health_status == "failing";
}

std::string managedPriceBotUnavailableReason(const ManagedPriceBotStatus& status) {
    const std::string own = "this node's own price bot";
    if (status.state == "not_installed")
        return status.supported ? own + " is not installed (the " + std::string(kPriceBotPackage) + " package)"
                                : own + " does not run on this platform";
    if (status.state == "refused") return own + " cannot run: " + status.reason;
    if (status.state == "backing_off")
        return own + " stopped (" + status.reason + ") and restarts" +
               (status.next_start_at ? " at " + formatPriceCatalogTime(*status.next_start_at) : std::string(" soon"));
    if (status.state == "standby") return own + " is on standby for a linked publisher";
    if (status.state == "not_needed") return own + " is not running";
    if (!status.publish_error.empty()) return own + " published a catalog that was refused: " + status.publish_error;
    if (status.health_status == "failing") return own + " could not publish a price catalog in its latest cycle";
    return own + " has not published a price catalog yet";
}

ManagedPriceBotStatus managedPriceBotStatus() {
    std::scoped_lock lock(price_bot_supervisor_detail::gStatusMutex);
    return price_bot_supervisor_detail::statusSlot();
}

void publishManagedPriceBotStatus(ManagedPriceBotStatus status) {
    std::scoped_lock lock(price_bot_supervisor_detail::gStatusMutex);
    price_bot_supervisor_detail::statusSlot() = std::move(status);
}

// ---- the supervisor -------------------------------------------------------------------------------------------------

PriceBotSupervisor::PriceBotSupervisor(PriceBotHost& host, PriceBotSupervisorPolicy policy, const bool supported)
    : host_(host), policy_(std::move(policy)), supported_(supported), backoff_(policy_.first_backoff) {
    status_.supported = supported_;
}

std::optional<long long> PriceBotSupervisor::childPid() const {
    if (!child_) return std::nullopt;
    return child_->pid;
}

std::vector<std::pair<std::string, std::string>> PriceBotSupervisor::environmentFor(const PriceBotNeed& need) const {
    std::string providers;
    for (const auto& provider : need.providers) providers += (providers.empty() ? "" : ",") + provider;
    return {{"PRICE_BOT_STATE_DIR", policy_.state_dir.string()},
            {"PRICE_BOT_PUBLIC_DIR", policy_.public_dir.string()},
            {"PRICE_BOT_PROVIDERS", providers},
            {"PRICE_BOT_REFRESH_INTERVAL", price_bot_supervisor_detail::formatInterval(policy_.refresh_interval)},
            {"PRICE_BOT_SIGNING_PRIVATE_KEY_FD", std::to_string(kPriceBotKeyFd)}};
}

std::string PriceBotSupervisor::fingerprintFor(const PriceBotNeed& need) const {
    std::string out;
    for (const auto& [name, value] : environmentFor(need)) out += name + '=' + value + '\n';
    return out + "key=" + key_id_;
}

const PriceBotSupervisor::ContractCheck& PriceBotSupervisor::checkContract(const PriceBotProbe& probe, const PriceTime now) {
    if (contract_ && contract_->identity == probe.identity &&
        (!contract_->failed_to_run || now < contract_->checked_at + policy_.retry))
        return *contract_;
    ContractCheck check{.identity = probe.identity, .info = std::nullopt, .problem = {}, .failed_to_run = false,
                        .checked_at = now};
    std::string error;
    if (const auto out = host_.runContract(probe.path, error); !out) {
        check.failed_to_run = true;
        check.problem = "its contract command failed: " + error;
    } else if (auto info = parsePriceBotContract(*out, error); !info) {
        check.problem = "its contract command printed no valid contract: " + error;
    } else {
        check.problem = priceBotContractProblem(*info);
        check.info = std::move(info);
    }
    contract_ = std::move(check);
    return *contract_;
}

void PriceBotSupervisor::requestStop(const StopReason reason, const PriceTime now) {
    if (!child_ || child_->stop != StopReason::None) return;
    host_.signal(child_->pid, SIGTERM);
    child_->stop = reason;
    child_->kill_at = now + policy_.stop_grace;
}

void PriceBotSupervisor::escalate(const PriceTime now, Tick& out) {
    if (!child_ || child_->stop == StopReason::None || !child_->kill_at) return;
    if (now >= *child_->kill_at) {
        if (!child_->killed) {
            host_.signal(child_->pid, SIGKILL);
            child_->killed = true;
        }
        return;
    }
    out.next = std::min(out.next, *child_->kill_at);
}

void PriceBotSupervisor::crashed(const PriceTime now, std::string reason) {
    ++crashes_;
    start_at_ = now + backoff_;
    backoff_reason_ = std::move(reason);
    backoff_ = std::min(backoff_ * 2, policy_.max_backoff);
}

void PriceBotSupervisor::onExit(const PriceBotExit& exit, const PriceTime now) {
    const Child child = *child_;
    child_.reset();
    health_.reset();
    upgrade_refused_.clear();  // no child is kept any more: the replacement is checked (and refused) as a start
    last_exit_ = exit;
    last_exit_at_ = now;
    last_exit_requested_ = child.stop != StopReason::None && child.stop != StopReason::Hung;
    if (child.healthy && now - child.started >= policy_.healthy_run) {
        crashes_ = 0;
        backoff_ = policy_.first_backoff;
    }

    switch (child.stop) {
        case StopReason::Restart:
        case StopReason::NotWanted:
        case StopReason::Shutdown:
            start_at_.reset();
            backoff_reason_.clear();
            return;
        case StopReason::Hung:
            crashed(now, child.hang_detail);
            return;
        case StopReason::None:
            break;
    }
    if (exit.code == 0) {
        crashed(now, "it stopped on its own (exit 0)");
    } else if (exit.code == 64) {
        refusal_ = Refusal{.kind = "usage", .reason = "it refused its arguments (exit 64, usage error)",
                           .identity = child.identity, .fingerprint = child.fingerprint};
    } else if (exit.code == 78) {
        refusal_ = Refusal{.kind = "configuration",
                           .reason = "it refused its configuration (exit 78): the environment, the signing key or the "
                                     "provider list; it is not restarted until the executable or the configuration "
                                     "changes",
                           .identity = child.identity, .fingerprint = child.fingerprint};
    } else if (exit.code == 77) {
        // Whatever the configuration: the same executable on the same kernel cannot confine itself next time either.
        refusal_ = Refusal{.kind = "sandbox",
                           .reason = "it could not confine itself on this host (exit 77): the kernel lacks Landlock or "
                                     "seccomp, and it never fetches or parses unconfined; it is not restarted until the "
                                     "executable changes or the server restarts",
                           .identity = child.identity, .fingerprint = {}};
    } else if (exit.code == 75) {
        start_at_ = now + policy_.lock_backoff;
        backoff_reason_ = "another process holds its state directory's lock (exit 75)";
    } else {
        crashed(now, "it crashed (" + describePriceBotExit(exit) + ")");
    }
}

void PriceBotSupervisor::superviseChild(const PriceBotNeed& need, const PriceBotProbe& probe, const PriceTime now,
                                        Tick& out) {
    auto& child = *child_;
    if (child.stop != StopReason::None) {
        escalate(now, out);
        return;
    }

    health_ = host_.readHealth();
    const bool own = health_ && health_->pid && *health_->pid == child.pid;

    // A package upgrade replaced the executable under the running child.
    if (probe.kind == PriceBotProbe::Kind::Ready && probe.identity != child.identity) {
        const auto& check = checkContract(probe, now);
        if (check.problem.empty()) {
            upgrade_refused_.clear();
            requestStop(StopReason::Restart, now);
            escalate(now, out);
            return;
        }
        upgrade_refused_ = "the replaced executable cannot run: " + check.problem +
                           "; the running price bot is kept until it stops";
    } else {
        upgrade_refused_.clear();
    }

    if (fingerprintFor(need) != child.fingerprint) {
        requestStop(StopReason::Restart, now);
        escalate(now, out);
        return;
    }

    auto alive = child.started;
    if (own && health_->updated_at) alive = std::max(alive, *health_->updated_at);
    if (now - alive > policy_.refresh_interval + policy_.hang_margin) {
        child.hang_detail = "it stopped answering: its health.json was last updated " +
                            (own && health_->updated_at ? formatPriceCatalogTime(*health_->updated_at)
                                                        : std::string("never, since it started at ") +
                                                              formatPriceCatalogTime(child.started));
        requestStop(StopReason::Hung, now);
        escalate(now, out);
        return;
    }

    if (own && !health_->status.empty() && health_->status != "starting") {
        child.healthy = true;
        if (now - child.started >= policy_.healthy_run) {
            crashes_ = 0;
            backoff_ = policy_.first_backoff;
        }
    }
}

void PriceBotSupervisor::tryStart(const PriceBotNeed& need, const PriceBotProbe& probe, const PriceTime now, Tick& out) {
    if (probe.kind != PriceBotProbe::Kind::Ready) return;  // reported: not installed, or refused as untrusted

    if (refusal_) {
        if (refusal_->identity == probe.identity &&
            (refusal_->fingerprint.empty() || refusal_->fingerprint == fingerprintFor(need)))
            return;
        refusal_.reset();  // the executable or the configuration changed
    }
    if (start_at_ && now < *start_at_) {
        out.next = std::min(out.next, *start_at_);
        return;
    }

    const auto& check = checkContract(probe, now);
    if (!check.problem.empty()) {
        if (check.failed_to_run) out.next = std::min(out.next, check.checked_at + policy_.retry);
        return;
    }
    const auto contract = check.info;

    if (key_retry_at_ && now < *key_retry_at_) {
        out.next = std::min(out.next, *key_retry_at_);
        return;
    }
    const auto key = host_.signingKey();
    if (!key.ok) {
        key_error_ = key.error;
        key_retry_at_ = now + policy_.retry;
        out.next = std::min(out.next, *key_retry_at_);
        return;
    }
    key_error_.clear();
    key_retry_at_.reset();
    if (key.key_id != key_id_) {
        key_id_ = key.key_id;
        consumed_.reset();  // a release signed by another key is read again, and refused or stored
    }

    std::string error;
    if (!host_.prepareDirectories(error)) {
        crashed(now, "its directories could not be prepared: " + error);
        return;
    }
    const auto pid = host_.spawn({.executable = probe.path, .environment = environmentFor(need)}, error);
    if (!pid) {
        crashed(now, "it could not be started: " + error);
        return;
    }
    child_ = Child{.pid = *pid, .started = now, .identity = probe.identity, .contract = contract,
                   .fingerprint = fingerprintFor(need), .stop = StopReason::None, .kill_at = std::nullopt,
                   .killed = false, .healthy = false, .hang_detail = {}};
    health_.reset();
    start_at_.reset();
    backoff_reason_.clear();
}

PriceBotSupervisor::Tick PriceBotSupervisor::tick(const PriceBotNeed& need, const PriceTime now) {
    Tick out{.next = now + policy_.poll, .publish = std::nullopt};
    if (child_)
        if (const auto exit = host_.reap(child_->pid)) onExit(*exit, now);

    if (shutdown_) {
        escalate(now, out);
        report(need, {}, now);
        return out;
    }

    const auto probe = supported_ ? host_.probe()
                                  : PriceBotProbe{.kind = PriceBotProbe::Kind::Missing,
                                                  .detail = "the price bot does not run on this platform",
                                                  .path = {}, .identity = {}};

    if (!need.wanted()) {
        // Off, undecided or nothing priced: no child, and an installed or upgraded executable starts nothing. A crash
        // history does not carry over to the next time it is wanted; a refusal does (the same executable and
        // configuration would be refused again).
        if (child_) {
            requestStop(StopReason::NotWanted, now);
            escalate(now, out);
        }
        start_at_.reset();
        backoff_reason_.clear();
        backoff_ = policy_.first_backoff;
        crashes_ = 0;
        key_retry_at_.reset();
        report(need, probe, now);
        return out;
    }

    // What the child published: offered once per release, once the key it is verified under is known.
    if (!key_id_.empty())
        if (const auto release = host_.currentRelease(); release && release != consumed_) out.publish = release;

    if (child_) superviseChild(need, probe, now, out);
    else tryStart(need, probe, now, out);
    report(need, probe, now);
    return out;
}

void PriceBotSupervisor::consumed(const std::string& release, const std::string& error) {
    consumed_ = release;
    publish_error_ = error;
}

void PriceBotSupervisor::beginShutdown(const PriceTime now) {
    shutdown_ = true;
    if (child_ && child_->stop == StopReason::None) requestStop(StopReason::Shutdown, now);
    else if (child_ && child_->kill_at) child_->kill_at = std::min(*child_->kill_at, now + policy_.stop_grace);
}

void PriceBotSupervisor::report(const PriceBotNeed& need, const PriceBotProbe& probe, const PriceTime now) {
    ManagedPriceBotStatus s;
    s.supported = supported_;
    s.needed = need.wanted();
    s.providers = need.providers;
    s.consecutive_crashes = crashes_;
    s.crash_finding = crashes_ >= policy_.crash_finding_after;
    s.crash_finding_after = policy_.crash_finding_after;
    s.last_exit = last_exit_;
    s.last_exit_at = last_exit_at_;
    s.last_exit_requested = last_exit_requested_;
    s.upgrade_refused = upgrade_refused_;
    s.publish_error = publish_error_;
    if (start_at_ && now < *start_at_) s.next_start_at = start_at_;

    const PriceBotContractInfo* info = nullptr;
    if (child_ && child_->contract) info = &*child_->contract;
    else if (contract_ && contract_->info && contract_->identity == probe.identity) info = &*contract_->info;
    if (info) {
        s.contract = info->contract;
        s.bundle = info->bundle;
        s.version = info->version;
        s.commit = info->commit;
    }

    if (child_) {
        s.pid = child_->pid;
        if (health_ && health_->pid && *health_->pid == child_->pid) {
            s.health_status = health_->status;
            s.last_publish_at = health_->last_publish_at;
        }
    }

    const auto refused = [&s](std::string kind, std::string reason) {
        s.state = "refused";
        s.refusal = std::move(kind);
        s.reason = std::move(reason);
    };
    if (shutdown_ || !need.wanted()) {
        if (!shutdown_ && need.standby && need.enabled && need.decided && need.upstream) {
            s.state = "standby";
            s.reason = "a longer-running linked server provides current prices for these upstreams";
        } else if (!shutdown_ && probe.kind == PriceBotProbe::Kind::Missing) {
            s.state = "not_installed";
            s.reason = probe.detail;
        } else {
            s.state = "not_needed";
        }
    } else if (child_) {
        s.state = !s.health_status.empty() && s.health_status != "starting" ? "running" : "starting";
    } else if (probe.kind == PriceBotProbe::Kind::Missing) {
        s.state = "not_installed";
        s.reason = probe.detail;
    } else if (probe.kind == PriceBotProbe::Kind::Untrusted) {
        refused("untrusted", probe.detail);
    } else if (refusal_ && refusal_->identity == probe.identity &&
               (refusal_->fingerprint.empty() || refusal_->fingerprint == fingerprintFor(need))) {
        refused(refusal_->kind, refusal_->reason);
    } else if (contract_ && contract_->identity == probe.identity && !contract_->problem.empty()) {
        refused("contract", contract_->problem);
    } else if (!key_error_.empty()) {
        refused("key", "this node's price catalog signing key cannot be read (it is never replaced on its own): " +
                           key_error_);
    } else if (s.next_start_at) {
        s.state = "backing_off";
        s.reason = backoff_reason_;
    } else {
        s.state = "starting";
    }
    status_ = std::move(s);
}

} // namespace vh::storage::s3::pricing
