#pragma once

#include <nlohmann/json.hpp>

#include <optional>
#include <string>

// How `vh setup guide` shows the setup guide (ops::setup_guide::get's JSON) on a terminal, and what a typed line means.
// No I/O, so it can be tested.
namespace vh::protocols::shell::setup_guide {

// The question's id to open with, "" for the summary: the one it was left at if that is still open, else the first open one.
[[nodiscard]] std::string startAt(const nlohmann::json& guide);
// The question after (or before) `question`; "" past the end, nullopt before the start.
[[nodiscard]] std::string after(const nlohmann::json& guide, const std::string& question);
[[nodiscard]] std::optional<std::string> before(const nlohmann::json& guide, const std::string& question);
[[nodiscard]] const nlohmann::json& questionOf(const nlohmann::json& guide, const std::string& question);

[[nodiscard]] std::string page(const nlohmann::json& guide, const std::string& question);
// One question with its choices, also outside the guide (`vh setup change`), and the choice an empty line takes ("Your
// choice [2]").
[[nodiscard]] std::string questionText(const nlohmann::json& question);
[[nodiscard]] std::string choicePrompt(const nlohmann::json& question);
// Wrapped at spaces, every line indented.
[[nodiscard]] std::string wrapped(const std::string& words, const std::string& indent = "");
// "Your choice [2], b to go back, ...": what can be typed.
[[nodiscard]] std::string ask(const nlohmann::json& guide, const std::string& question);
[[nodiscard]] std::string summary(const nlohmann::json& guide);

struct Input {
    enum class Kind { Choice, Skip, Back, Recommended, Quit, Unknown } kind{Kind::Unknown};
    std::string choice{};   // Choice
    std::string why{};      // Unknown: what to say
};
// An empty line takes what the question opens with.
[[nodiscard]] Input parse(const nlohmann::json& question, std::string line);

// Whether an answer would change or decide anything; without, the guide just goes on.
[[nodiscard]] bool needsSaving(const nlohmann::json& question, const std::string& choice);

}
