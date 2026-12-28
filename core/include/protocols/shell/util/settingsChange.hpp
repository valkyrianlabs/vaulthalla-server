#pragma once

#include <nlohmann/json.hpp>

#include <optional>
#include <string>
#include <vector>

// `vh setup change` on a terminal: which question comes next and what the lists say, from ops::settings_change::get's JSON
// (the catalog). The console does the same in web/src/features/settings/change/model.ts. No I/O, so it can be tested.
namespace vh::protocols::shell::settings_change {

inline constexpr const char* kAll = "all";

// What was picked so far; `vault` is kAll or a vault's id.
struct Picked {
    std::string topic, part, vault;
    bool operator==(const Picked&) const = default;
};

enum class Step { Topic, Part, Vault, Question };

// Fills in what there is only one answer to, and says what to ask next.
[[nodiscard]] Step next(const nlohmann::json& catalog, Picked& picked);

struct Row {
    std::string id, title, value;   // what is set, may be empty
};
[[nodiscard]] std::vector<Row> rows(const nlohmann::json& catalog, const Picked& picked, Step step);
[[nodiscard]] std::string menu(const std::string& title, const std::vector<Row>& rows);
// "I'd like to change who can get in › when people are signed out …"
[[nodiscard]] std::string sentence(const nlohmann::json& catalog, const Picked& picked);
// Everything with what is set, for a call without a terminal.
[[nodiscard]] std::string overview(const nlohmann::json& catalog);
// What ops::settings_change::review answered.
[[nodiscard]] std::string review(const nlohmann::json& catalog, const Picked& picked, const nlohmann::json& review);

}
