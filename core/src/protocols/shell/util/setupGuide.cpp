#include "protocols/shell/util/setupGuide.hpp"

#include "protocols/shell/Table.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace vh::protocols::shell::setup_guide {

using json = nlohmann::json;

namespace {

constexpr std::size_t kGuideColumns = 92;

std::vector<const json*> guideQuestions(const json& guide) {
    std::vector<const json*> all;
    for (const auto& step : guide.at("steps"))
        for (const auto& q : step.at("questions")) all.push_back(&q);
    return all;
}

std::size_t guideIndex(const std::vector<const json*>& all, const std::string& id) {
    const auto at = std::ranges::find_if(all, [&](const json* q) { return q->at("id") == id; });
    if (at == all.end()) throw std::out_of_range("the setup guide has no question '" + id + "'");
    return static_cast<std::size_t>(at - all.begin());
}

bool guideAvailable(const json& q, const json& choice) {
    return choice.at("unavailable").get_ref<const std::string&>().empty() || choice.at("id") == q.at("current");
}

// The number of the choice an empty line takes; 0 for none.
std::size_t guideDefault(const json& q) {
    for (const auto* key : {"preselected", "current"}) {
        std::size_t number = 0;
        for (const auto& c : q.at("choices")) {
            ++number;
            if (c.at("id") == q.at(key) && guideAvailable(q, c)) return number;
        }
    }
    return 0;
}

bool guideNothingToChoose(const json& q) {
    return std::ranges::all_of(q.at("choices"), [](const json& c) { return !c.at("unavailable").get<std::string>().empty(); });
}

}

std::string wrapped(const std::string& words, const std::string& indent) {
    std::string out, line, word;
    std::istringstream in(words);
    while (in >> word) {
        if (!line.empty() && indent.size() + text::width(line) + 1 + text::width(word) > kGuideColumns) {
            out += indent + line + "\n";
            line.clear();
        }
        line += (line.empty() ? "" : " ") + word;
    }
    return line.empty() ? out : out + indent + line + "\n";
}

const json& questionOf(const json& guide, const std::string& question) {
    const auto all = guideQuestions(guide);
    return *all[guideIndex(all, question)];
}

std::string startAt(const json& guide) {
    if (guide.at("status") == "finished") return "";
    std::string first;
    for (const auto* q : guideQuestions(guide)) {
        if (q->at("answered").get<bool>()) continue;
        if (q->at("id") == guide.at("question")) return q->at("id");
        if (first.empty()) first = q->at("id");
    }
    return first;
}

std::string after(const json& guide, const std::string& question) {
    const auto all = guideQuestions(guide);
    const auto next = guideIndex(all, question) + 1;
    return next < all.size() ? all[next]->at("id").get<std::string>() : "";
}

std::optional<std::string> before(const json& guide, const std::string& question) {
    const auto all = guideQuestions(guide);
    if (question.empty()) return all.back()->at("id").get<std::string>();
    const auto at = guideIndex(all, question);
    if (at == 0) return std::nullopt;
    return all[at - 1]->at("id").get<std::string>();
}

std::string questionText(const json& q) {
    std::string out;
    out += wrapped(q.at("title")) + wrapped(q.at("text")) + "\n";
    if (guideNothingToChoose(q)) {
        out += wrapped(q.at("choices").front().at("unavailable"), "  ");
    } else {
        std::size_t n = 0;
        for (const auto& c : q.at("choices")) {
            std::string notes;
            if (c.at("id") == q.at("current")) notes = "set now";
            if (c.at("id") == q.at("recommended")) notes += notes.empty() ? "recommended" : ", recommended";
            out += "  " + std::to_string(++n) + "  " + c.at("title").get<std::string>() + (notes.empty() ? "" : "  (" + notes + ")") + "\n";
            out += wrapped(guideAvailable(q, c) ? c.at("text") : c.at("unavailable"), "     ");
        }
        if (q.at("current") == "" && q.at("answer") != "" && q.at("id") != "keys")
            out += "\n" + wrapped("Set now: " + q.at("answer").get<std::string>());
    }
    out += "\n" + wrapped("Keep in mind: " + q.at("keep_in_mind").get<std::string>());
    std::string last;
    for (const auto& key : q.at("keys")) last += (last.empty() ? "" : ", ") + key.get<std::string>();
    if (q.at("applies") != "") last += (last.empty() ? "" : ". ") + q.at("applies").get<std::string>();
    if (!last.empty()) out += wrapped(last);
    return out + "\n";
}

std::string choicePrompt(const json& q) {
    const auto usual = guideDefault(q);
    std::string out = usual ? "Your choice [" + std::to_string(usual) + "]" : "Your choice";
    if (!usual && q.at("answered").get<bool>()) out += ", Enter to leave it as it is";
    return out;
}

std::string page(const json& guide, const std::string& question) {
    const auto all = guideQuestions(guide);
    const auto number = guideIndex(all, question) + 1;
    const auto& q = *all[number - 1];
    std::string step;
    for (const auto& s : guide.at("steps"))
        for (const auto& other : s.at("questions"))
            if (other.at("id") == question) step = s.at("title");

    return "\n" + step + "  (question " + std::to_string(number) + " of " + std::to_string(all.size()) + ")\n\n" + questionText(q);
}

std::string ask(const json& guide, const std::string& question) {
    const auto& q = questionOf(guide, question);
    auto out = guideNothingToChoose(q) ? std::string("Enter to go on") : choicePrompt(q);
    if (before(guide, question)) out += ", b to go back";
    return out + ", r for all recommended settings, q to go on later:";
}

Input parse(const json& q, std::string line) {
    using enum Input::Kind;
    std::erase_if(line, [](const unsigned char c) { return std::isspace(c); });
    std::ranges::transform(line, line.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (line == "q") return {.kind = Quit};
    if (line == "b") return {.kind = Back};
    if (line == "r") return {.kind = Recommended};

    const auto& choices = q.at("choices");
    if (guideNothingToChoose(q)) return line.empty() ? Input{.kind = Skip} : Input{.why = "Press Enter to go on."};
    std::size_t number = 0;
    if (line.empty() && !guideDefault(q) && q.at("answered").get<bool>()) return {.kind = Skip};
    if (line.empty()) number = guideDefault(q);
    else if (const auto [end, error] = std::from_chars(line.data(), line.data() + line.size(), number);
             error != std::errc{} || end != line.data() + line.size()) number = 0;
    if (number < 1 || number > choices.size()) return {.why = "Type a number from 1 to " + std::to_string(choices.size()) + "."};
    const auto& c = choices[number - 1];
    if (!guideAvailable(q, c)) return {.why = c.at("unavailable")};
    return {.kind = Choice, .choice = c.at("id")};
}

bool needsSaving(const json& q, const std::string& choice) { return !q.at("answered").get<bool>() || q.at("current") != choice; }

std::string summary(const json& guide) {
    const auto all = guideQuestions(guide);
    std::string out = guide.at("answered") == guide.at("total") ? "\nYour server is set up.\n" : "\nYour settings so far.\n";
    if (!guide.at("open").empty()) {
        out += "\nStill open:\n";
        for (const auto& item : guide.at("open"))
            out += wrapped(item.at("title").get<std::string>() + ". " + item.at("text").get<std::string>(), "  ");
    }
    out += "\nWhat is set:\n";
    std::size_t width = 0;
    for (const auto* q : all) width = std::max(width, q->at("name").get_ref<const std::string&>().size());
    for (const auto* q : all) {
        auto name = q->at("name").get<std::string>();
        name.resize(width, ' ');
        out += "  " + name + "  " + q->at("answer").get<std::string>() + "\n";
    }
    for (const auto& fact : guide.at("facts"))
        if (fact.contains("url")) out += "\n" + guideText(fact.at("text").get<std::string>(), "") + fact.at("url").get<std::string>() + "\n";
    return out + "\nChange any of this later with `vh setup guide`, or in the web console under Settings.\n";
}

}
