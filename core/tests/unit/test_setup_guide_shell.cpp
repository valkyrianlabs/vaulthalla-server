// `vh setup guide` without a terminal: what a page shows, and what a typed line means.

#include "ops/SetupGuide.hpp"
#include "protocols/shell/util/setupGuide.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <string>

namespace vh::test_setup_guide_shell {

namespace guide = ops::setup_guide;
namespace shown = protocols::shell::setup_guide;
using json = nlohmann::json;
using Kind = shown::Input::Kind;

json newServer(const guide::Progress& progress = {}) {
    guide::Situation now;
    now.vaults = 1;
    now.vault_id = 1;
    now.vault_name = "Admin Default Vault";
    return guide::render(now, progress);
}

TEST(SetupGuideShell, WalksTheQuestionsInOrder) {
    const auto g = newServer();
    const auto first = shown::startAt(g);
    EXPECT_EQ(first, guide::questions().front().id);
    EXPECT_EQ(shown::before(g, first), std::nullopt);
    std::size_t count = 0;
    for (auto at = first; !at.empty(); at = shown::after(g, at)) {
        ++count;
        const auto next = shown::after(g, at);
        EXPECT_EQ(shown::before(g, next), at);
        const auto page = shown::page(g, at);
        EXPECT_NE(page.find("(question " + std::to_string(count) + " of "), std::string::npos) << page;
        EXPECT_NE(page.find("Keep in mind: "), std::string::npos) << page;
        // Nothing left to fill in, and no line a terminal would break in the middle of a word.
        EXPECT_EQ(page.find('{'), std::string::npos) << page;
        for (std::size_t from = 0, end; (end = page.find('\n', from)) != std::string::npos; from = end + 1)
            EXPECT_LE(end - from, 110u) << page.substr(from, end - from);
    }
    EXPECT_EQ(count, guide::questions().size());
}

TEST(SetupGuideShell, GoesOnWhereItWasLeft) {
    EXPECT_EQ(shown::startAt(newServer({.status = "later", .question = "idle"})), "idle");
    EXPECT_EQ(shown::startAt(newServer({.status = "later", .question = "deleted_vaults", .answers = {{"deleted_vaults", "day"}}})),
              guide::questions()[1].id);
    EXPECT_EQ(shown::startAt(newServer({.status = "finished"})), "");
}

TEST(SetupGuideShell, ReadsNumbersAndLetters) {
    const auto g = newServer();
    const auto q = shown::questionOf(g, "deleted_vaults");
    EXPECT_EQ(shown::parse(q, "1").choice, q.at("choices")[0].at("id").get<std::string>());
    EXPECT_EQ(shown::parse(q, " 3 ").choice, q.at("choices")[2].at("id").get<std::string>());
    EXPECT_EQ(shown::parse(q, "").choice, q.at("preselected").get<std::string>());
    EXPECT_EQ(shown::parse(q, "Q").kind, Kind::Quit);
    EXPECT_EQ(shown::parse(q, "b").kind, Kind::Back);
    EXPECT_EQ(shown::parse(q, "r").kind, Kind::Recommended);
    for (const auto* wrong : {"0", "4", "-1", "1x", "x", "99999999999999999999999"}) {
        const auto input = shown::parse(q, wrong);
        EXPECT_EQ(input.kind, Kind::Unknown) << wrong;
        EXPECT_EQ(input.why, "Type a number from 1 to 3.") << wrong;
    }
    EXPECT_NE(shown::ask(g, "deleted_vaults").find("[2]"), std::string::npos);
}

TEST(SetupGuideShell, EnterKeepsAValueTheGuideDoesNotOffer) {
    guide::Situation now;
    now.vaults = 1;
    now.config.caching.max_size_mb = 5000;
    const auto g = guide::render(now, {.status = "started"});
    const auto q = shown::questionOf(g, "previews");
    EXPECT_EQ(shown::parse(q, "").kind, Kind::Skip);
    EXPECT_EQ(shown::parse(q, "1").choice, "gb_2");
    EXPECT_NE(shown::ask(g, "previews").find("Enter to leave it as it is"), std::string::npos);
    EXPECT_NE(shown::page(g, "previews").find("Set now: 5000 MB"), std::string::npos);
    // The keys have no value of their own: a choice is needed.
    EXPECT_EQ(shown::parse(shown::questionOf(g, "keys"), "").kind, Kind::Unknown);
}

TEST(SetupGuideShell, SaysWhyAChoiceCantBeTaken) {
    // Passkeys belong to an address, and a terminal has none.
    const auto g = newServer();
    const auto q = shown::questionOf(g, "passkeys");
    const auto input = shown::parse(q, "1");
    EXPECT_EQ(input.kind, Kind::Unknown);
    EXPECT_EQ(input.why, q.at("choices")[0].at("unavailable").get<std::string>());
    EXPECT_FALSE(input.why.empty());
}

TEST(SetupGuideShell, SavesOnlyWhatIsNew) {
    const auto fresh = newServer();
    EXPECT_TRUE(shown::needsSaving(shown::questionOf(fresh, "deleted_vaults"), "day"));
    const auto told = newServer({.status = "later", .answers = {{"deleted_vaults", "day"}}});
    const auto q = shown::questionOf(told, "deleted_vaults");
    EXPECT_FALSE(shown::needsSaving(q, q.at("current").get<std::string>()));
    EXPECT_TRUE(shown::needsSaving(q, "week"));
}

TEST(SetupGuideShell, TheSummaryNamesEveryQuestionAndWhatIsOpen) {
    const auto g = newServer();
    const auto text = shown::summary(g);
    for (const auto& q : guide::questions()) EXPECT_NE(text.find("  " + q.name), std::string::npos) << q.name;
    for (const auto& item : g.at("open")) EXPECT_NE(text.find(item.at("title").get<std::string>()), std::string::npos);
    EXPECT_NE(text.find("https://vaulthalla.io/docs/server/getting-started/use-vaulthalla-well\n"), std::string::npos);
}

}
