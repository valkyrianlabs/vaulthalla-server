#pragma once

#include "health/History.hpp"

#include <pqxx/transaction>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

// health_finding_event and server_start (migration 224). Trusted: health::history writes, ops::health authorizes reads.
namespace vh::db::query::health {

struct FindingEvent {
    using Event = ::vh::health::history::Event;

    // History older than this goes, and beyond the newest kKeptEach events of one finding whatever is older than a week, so
    // that a finding that comes and goes all the time stays bounded and is still counted right. An open finding keeps its last
    // event however old it is.
    static constexpr int kKeptDays = 90;
    static constexpr int kKeptEach = 500;

    // The last event of every finding that is open. In the caller's transaction: what it compares and what it adds are one.
    [[nodiscard]] static std::vector<Event> open(pqxx::work& txn);
    static void add(pqxx::work& txn, const std::vector<Event>& events);
    // How often each finding opened since then.
    [[nodiscard]] static std::map<::vh::health::Key, std::uint64_t> openedSince(pqxx::work& txn, std::uint64_t since);
    static void purge(pqxx::work& txn, std::uint64_t now);

    // Newest first, since <= at < until.
    [[nodiscard]] static std::vector<Event> between(std::uint64_t since, std::uint64_t until, std::size_t limit);
};

struct ServerStart {
    std::uint64_t at = 0;
    std::string version{};
    std::optional<std::string> previousVersion{};   // of the start before; unset for the first one recorded

    static void add(std::uint64_t at, const std::string& version);
    [[nodiscard]] static std::vector<ServerStart> between(std::uint64_t since, std::uint64_t until, std::size_t limit);
};

}
