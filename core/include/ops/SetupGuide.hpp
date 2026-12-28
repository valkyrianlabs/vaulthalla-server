#pragma once

#include "ops/Actor.hpp"
#include "config/Config.hpp"
#include "recovery/Model.hpp"

#include <nlohmann/json.hpp>

#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// The first-time setup guide: what a new administrator should have decided, one question at a time. One list, on the
// server, read by the web console, Vaulthalla Desktop and `vh`: texts, choices, what is recommended and what is set now.
// An answer is saved at once and changes only the setting it is about (ops::config::saveGuideSettings, or the operation
// that owns the setting). Super admins only.
//
// Every key of config.yaml is sorted: a question, one line (facts), or the reference documentation only
// (core/tests/unit/test_setup_guide.cpp fails on a key nobody sorted).
namespace vh::ops::setup_guide {

using Config = vh::config::Config;

// Texts may name {host} (where passkeys belong), {signin_days}, {device_port}, {amount} and {vault}; render() fills them in.
struct Choice {
    std::string id, title, text;
    std::string answer;   // how the summary says it
};

struct Fact {
    std::string text;
    std::vector<std::string> keys;   // config.yaml, may be empty
    std::string url{};               // where to read more, may be empty
};

struct Step {
    std::string id, title;
    std::vector<Fact> facts;
};

struct Question {
    std::string id, step;
    std::string name;        // in lists
    std::string title, text, keep_in_mind;
    std::string applies{};   // when an answer takes effect
    std::vector<std::string> keys{}; // config.yaml; empty: kept elsewhere
    std::vector<Choice> choices;
    std::string recommended{};       // empty: nothing to recommend
    // The questions that are settings. `now`: the choice config.yaml amounts to, "" for a value the guide doesn't offer,
    // which `other` puts into words. `careful`: "Use recommended settings" leaves the value alone, because it protects as
    // much as the recommendation, or because nothing says the recommendation is better than what somebody chose.
    std::function<std::string(const Config&)> now{};
    std::function<std::string(const Config&)> other{};
    std::function<void(Config&, const std::string& choice)> set{};
    std::function<bool(const Config&)> careful{};
};

[[nodiscard]] const std::vector<Step>& steps();
[[nodiscard]] const std::vector<Question>& questions();
[[nodiscard]] const std::vector<Fact>& facts();          // "Good to know", at the end
[[nodiscard]] const Question& question(std::string_view id);   // Invalid when there is none

// Whether `dotted` is a key the guide may write (or lies under one).
[[nodiscard]] bool isGuideKey(const std::string& dotted);

// ---- what the guide shows, from what is true on the server. Pure, so it can be tested without one. --------------------

inline constexpr const char* kSuggestedAmount = "10";   // US dollars a month
inline constexpr unsigned int kKeepVersions = 10;

struct Situation {
    Config config{};
    std::string passkey_host;              // the name passkeys belong to, or would; empty: not possible at this address
    unsigned int vaults{};                 // live ones
    std::optional<uint32_t> vault_id{};    // the only one (a new install comes with one)
    std::string vault_name;
    bool vault_has_bucket{false};
    bool keys_exist{false}, keys_backed_up{false};
    std::optional<std::string> warn_above{};   // US dollars a month
    // What the server-wide budget is beyond a monthly warning in dollars, which the guide leaves alone.
    bool budget_limits{false};                 // it stops work, or has a daily or per-run limit
    std::string budget_other{};                // in words, when it is in another currency
    std::optional<vh::recovery::LocalVersioningPolicy> versions{};   // of the only vault
    bool looks_up_prices{true};            // false on a Mac: no price bot there
};

struct Progress {
    std::string status{"new"};             // new | offered | started | later | dismissed | finished
    bool fresh{true};                      // a new install, not an upgraded server
    std::optional<std::string> question{};
    nlohmann::json answers = nlohmann::json::object();
};

// The choice in force ("" for something the guide doesn't offer) and how the summary says it.
[[nodiscard]] std::pair<std::string, std::string> current(const Question& q, const Situation& now);
// Why a choice can't be taken here, "" when it can.
[[nodiscard]] std::string unavailable(const Question& q, const std::string& choice, const Situation& now);
// A value the guide doesn't offer counts as answered: somebody decided it, and nobody has to give it up to go on.
[[nodiscard]] bool answered(const Question& q, const Progress& progress, const Situation& now);
// What "Use recommended settings" does with a question nobody has answered: the choice to set, or nullopt to leave it.
[[nodiscard]] std::optional<std::string> recommendedChange(const Question& q, const Situation& now);
// The choice a client opens the question with, "" for none: what is set, or on a new install what is recommended. Going
// through the guide with Continue alone therefore changes nothing on a server that was in use before.
[[nodiscard]] std::string preselected(const Question& q, const Progress& progress, const Situation& now);
[[nodiscard]] nlohmann::json render(const Situation& now, const Progress& progress);
// One question of it (the contract's SetupGuideQuestion), also for changing a setting by itself (ops::settings_change).
[[nodiscard]] nlohmann::json renderQuestion(const Question& q, const Situation& now, const Progress& progress);

// "https://files.example.com:8443" -> "files.example.com". Empty when passkeys can't work there: no HTTPS, or an address
// made of numbers.
[[nodiscard]] std::string passkeyHost(const std::string& origin);

// ---- the operations ----------------------------------------------------------------------------------------------------

struct Answer {
    std::string question, choice;
    // cost_warning: the amount a month, US dollars ("10").
    std::optional<std::string> value{};
    // The console's own address ("https://files.example.com"), which passkeys need; absent on any other surface.
    std::optional<std::string> origin{};
    // trash: files that are in it go sooner than they would (NeedsConfirmation says how many).
    bool confirm{false};
    // Changed by itself, not on the way through the guide, which stays where it was left.
    bool alone{false};
};

// What is true on the server now, for `origin` see Answer.
[[nodiscard]] Situation situation(const Actor& actor, const std::optional<std::string>& origin = std::nullopt);

// The whole guide as JSON (the contract's setup.guide.get). Nothing changes.
[[nodiscard]] nlohmann::json get(const Actor& actor, const std::optional<std::string>& origin = std::nullopt);
// Only where it stands: {status, question}. One small query: the console asks after every sign-in.
[[nodiscard]] nlohmann::json state(const Actor& actor);
// Saves one answer and returns the whole guide. The choice that is set already asks for no confirmation.
nlohmann::json answer(const Actor& actor, const Answer& answer);
// Every question nobody has answered yet: the recommended setting. Never lowers a protection that is on, creates no
// vault and leaves the keys on the list.
nlohmann::json useRecommended(const Actor& actor, const std::optional<std::string>& origin = std::nullopt);
// started | later | dismissed | finished, and where it was left.
nlohmann::json setState(const Actor& actor, const std::string& status, const std::optional<std::string>& question);

}
