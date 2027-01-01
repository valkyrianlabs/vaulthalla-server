#pragma once

#include "concurrency/AsyncService.hpp"
#include "config/Config.hpp"
#include "diag/rules/Fix.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// Carries out the rules (diag/rules/Rule.hpp): looks at the buckets in trouble, does what may be done by itself, once per incident,
// and records what became of it. What a person presses goes through ops::diag, and ends in the same record.
namespace vh::diag::rules {

// Everything it needs of the server; a test brings its own.
struct Hands {
    std::function<config::FixesConfig()> config;
    std::function<std::vector<Trouble>()> troubles;
    // When the bucket's next sync starts by the schedule; nullopt: one runs, or none is planned.
    std::function<std::optional<std::chrono::seconds>(vault::model::RemoteRef)> nextSyncIn;
    // The provider's address (or that of the AWS sign-in) answers. One unsigned request, which the provider doesn't charge.
    std::function<bool(const Trouble&)> answers;
    std::function<void(const Trouble&)> signIn;                                 // throws
    std::function<bool(vault::model::RemoteRef, bool byItself)> syncNow;         // false: no sync is planned for it
    std::function<bool(vault::model::RemoteRef)> restart;                       // false: none runs
    // The record (db::query::fixes::Fix).
    std::function<bool(const Rule&, const Trouble&)> claimable;
    std::function<std::optional<std::uint64_t>(const Rule&, const Trouble&)> claim;
    std::function<void(std::uint64_t, const std::string&)> couldNot;
    std::function<std::vector<Fix>()> settle;
    // A try that began, or what became of one: the audit trail, and whoever follows the findings.
    std::function<void(const Fix&)> tell;
};
[[nodiscard]] Hands serverHands();
// Into the audit trail (ids and the rule, never a name), and to whoever follows the findings.
void tell(const Fix& fix, std::optional<std::uint32_t> actorId = std::nullopt);

// Starts a remedy that is on record as `id`, for every action but UseRegion. What keeps it from starting is recorded, and returned.
std::optional<std::string> carryOut(const Hands& hands, const Rule& rule, const Trouble& trouble, std::uint64_t id, bool byItself);

class Watch {
public:
    using Clock = std::chrono::steady_clock;
    // A sync that starts this soon anyway is left to the schedule.
    static constexpr std::chrono::minutes kSoon{2};
    // Between two questions whether an address answers again; doubled each time it doesn't.
    static constexpr std::chrono::minutes kFirstAsk{1}, kLongestAsk{10};

    explicit Watch(Hands hands) : hands_(std::move(hands)) {}
    void pass(Clock::time_point now);

private:
    struct Asked {
        Clock::time_point next{};
        std::chrono::minutes wait{kFirstAsk};
    };
    [[nodiscard]] bool answersNow(const Trouble& trouble, Clock::time_point now);

    Hands hands_;
    std::map<std::string, Asked> asked_;   // by address: buckets of one provider share the question
};

class Service final : public concurrency::AsyncService {
public:
    static const std::shared_ptr<Service>& instance();
    Service() : AsyncService("FixService") {}
    static constexpr std::chrono::seconds kEvery{30};

protected:
    void runLoop() override;
};

// What the health answer shows: offers and the tries of incidents that still go on, by bucket; and what helped in the last day.
struct Board {
    std::vector<Fix> open{}, helped{};
};
[[nodiscard]] Board board() noexcept;   // empty while the database is away
// The offers among these troubles. `tellsProgress`: sync::Controller::tellsProgress, without which silence says nothing.
[[nodiscard]] std::vector<Fix> offers(const config::FixesConfig& config, const std::vector<Trouble>& troubles,
                                      const std::function<bool(vault::model::RemoteRef)>& tellsProgress);
// The running syncs that stand still.
[[nodiscard]] std::vector<Trouble> standingStill();

// Those of `open` that belong to a finding about these vaults.
[[nodiscard]] std::vector<Fix> of(std::string_view findingClass, const std::vector<std::uint32_t>& vaults, const std::vector<Fix>& open);

}
