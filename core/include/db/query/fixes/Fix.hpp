#pragma once

#include "diag/rules/Fix.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace vh::db::query::fixes {

// The buckets that are in trouble, and what was done about them (diag_fix, migration 230).
struct Fix {
    using Trouble = ::vh::diag::rules::Trouble;
    using Rule = ::vh::diag::rules::Rule;
    using Done = ::vh::diag::rules::Fix;

    // Of every vault that syncs, each bucket in use whose newest ended sync didn't succeed, or whose running one has moved nothing
    // for kStandsStillAfter. A cancelled run counts for nothing, and neither does one that just runs.
    [[nodiscard]] static std::vector<Trouble> troubles(std::optional<std::uint32_t> vaultId = std::nullopt);

    // Once per incident, by itself: records that the rule is being tried, unless it was since the bucket's last success, or within
    // kRest. nullopt: it may not. One statement decides, so two callers can't both get it.
    static constexpr std::chrono::minutes kRest{60};
    [[nodiscard]] static std::optional<std::uint64_t> claim(const Rule& rule, const Trouble& trouble);
    // What claim would say, without taking it.
    [[nodiscard]] static bool claimable(const Rule& rule, const Trouble& trouble);
    // By a person, as often as they press it; nullopt while it is being tried already.
    [[nodiscard]] static std::optional<std::uint64_t> add(const Rule& rule, const Trouble& trouble, const std::string& by);

    // It could not even be done: why.
    static void couldNot(std::uint64_t id, const std::string& note);
    // Looks what became of those being tried, by the first sync of the bucket that ended since, and returns what is known now.
    static constexpr std::chrono::minutes kEndsWithin{15};   // restart_sync: the old run has to
    static std::vector<Done> settle();

    // The newest of each rule and bucket of the incident that still goes on.
    [[nodiscard]] static std::vector<Done> ofOpenIncidents();
    // Those that helped, the newest first.
    [[nodiscard]] static std::vector<Done> helpedSince(std::chrono::hours ago);
    [[nodiscard]] static std::vector<Done> between(std::uint64_t since, std::uint64_t until, std::size_t limit);   // epoch seconds
    [[nodiscard]] static std::optional<Done> get(std::uint64_t id);

    // By rule, as far back as they are kept.
    struct Count {
        std::uint64_t applied{}, helped{};
        std::time_t last_at{};
    };
    [[nodiscard]] static std::map<std::string, Count> counts();

    // Which bucket a recorded sync was of.
    [[nodiscard]] static std::optional<RemoteRef> bucketOfRun(std::uint64_t runId);

    // After 90 days, but for what claim still has to know.
    static void purge();
};

}
