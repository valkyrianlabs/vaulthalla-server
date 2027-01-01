#pragma once

#include "health/Findings.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

// What became of the findings over time (migration 224, health_finding_event). A finding itself is computed and never stored;
// each time the cards are evaluated, this compares what they raise with what the history says is open and records only the
// difference: opened, severity_changed, cleared. health::snapshot() and health::annotate() call it, and the HealthNotifier
// evaluates every minute without anybody watching, so the history doesn't depend on a client.
namespace vh::health::history {

// What an evaluation knows besides the findings.
struct Seen {
    std::set<std::string> unchecked{};    // classes whose check could not run
    std::map<std::pair<std::string, std::string>, std::optional<double>> metrics{};   // card id and metric key -> its value
};

// The classes nothing can be said about: unchecked ones, and all of a card that could not be built ("<card id>.unavailable").
[[nodiscard]] std::set<std::string> unknownClasses(const std::vector<Active>& active, const Seen& seen);

struct Event {
    std::string cls{}, subject{};
    std::string kind{};                       // opened | severity_changed | cleared
    std::string severity{};                   // cleared: the last one it had
    std::optional<std::string> previousSeverity{};
    std::string message{};                    // "" when cleared
    std::uint64_t at = 0;
    std::uint64_t openedAt = 0;               // of the occurrence it belongs to
    std::vector<Evidence> evidence{};         // at that moment; cleared: the rule's, with the value the card shows now, if any
    std::vector<Subject> subjects{};
};

// The differences, pure. `open`: the last event of each finding that is open. A finding that isn't raised but can't be judged
// stays open.
[[nodiscard]] std::vector<Event> changes(const std::vector<Event>& open, const std::vector<Active>& active, const Seen& seen,
                                         std::uint64_t now);

struct Since {
    std::optional<std::uint64_t> openedAt{};
    std::optional<std::uint64_t> opened7d{};
};
// Records what changed and says since when each active finding is open. Never throws: while the database is away the findings
// that open are remembered with their time and written once it is back.
std::map<Key, Since> record(const std::vector<Active>& active, const Seen& seen, std::uint64_t now) noexcept;

// Records that this server started, with its version, once per process (server_start). False: not yet, try again.
bool recordServerStart(const std::string& version) noexcept;

// While the server stops, its services go one by one, which is no finding: nothing is recorded.
void setPaused(bool paused) noexcept;

// Forgets what is only in memory (test resets).
void resetForTesting();

}
