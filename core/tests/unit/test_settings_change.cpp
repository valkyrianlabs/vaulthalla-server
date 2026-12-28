// Changing a setting step by step, without a database: the list, what people type, and `vh setup change`'s order of
// questions. The console's side of the same is web/tests/e2e/settings-change.spec.ts.

#include "ops/SettingsChange.hpp"
#include "ops/SetupGuide.hpp"
#include "protocols/shell/util/settingsChange.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <set>
#include <string>
#include <vector>

namespace vh::test_settings_change {

namespace change = ops::settings_change;
namespace shown = protocols::shell::settings_change;
using json = nlohmann::json;
using shown::Picked;
using shown::Step;

std::string found(const std::string& typed) {
    std::string out;
    for (const auto* p : change::search(typed)) out += (out.empty() ? "" : " ") + p->id;
    return out;
}

// Two vaults: one as the server, one with a time of its own and a bucket others write to.
json catalog(const bool ownTime = true) {
    return change::render({}, {{.id = 4, .name = "Documents", .parts = {{"trash", "Like the whole server: One day", false}, {"versions", "Off", true},
                                                                        {"place", "On this server", true}}},
                               {.id = 7, .name = "Photos", .parts = {{"trash", "One week", ownTime}, {"versions", "The last 10", true},
                                                                     {"conflicts", "The later one", true}, {"place", "In a bucket as well", true}}}});
}

TEST(SettingsChange, TheListLeadsToEverythingTheGuideAsks) {
    std::set<std::string> ids;
    for (const auto& p : change::parts()) {
        EXPECT_TRUE(ids.insert(p.id).second) << p.id;
        EXPECT_TRUE(p.server || p.vault) << p.id;
        if (p.server) {
            EXPECT_NO_THROW((void)ops::setup_guide::question(p.id)) << p.id;
        }
        const bool listed = std::ranges::any_of(change::topics(), [&](const auto& t) { return t.id == p.topic; });
        EXPECT_TRUE(listed || (p.topic.empty() && p.vault)) << p.id;
        EXPECT_EQ(change::search(p.id).size(), 1u) << p.id;
    }
    // A question the guide gains has to be found here as well. `vault` is asked per vault: where its files are.
    for (const auto& q : ops::setup_guide::questions()) EXPECT_TRUE(q.id == "vault" || ids.contains(q.id)) << q.id;
    // The console opens the whole guide again at the first of these.
    EXPECT_EQ(change::parts().front().id, ops::setup_guide::questions().front().id);
    for (const auto& t : change::topics())
        EXPECT_TRUE(t.id == change::kOneVault || std::ranges::any_of(change::parts(), [&](const auto& p) { return p.topic == t.id; })) << t.id;
    EXPECT_THROW((void)change::part("nonsense"), ops::Invalid);
}

TEST(SettingsChange, FindsWhatPeopleType) {
    EXPECT_EQ(found("trash"), "trash");
    EXPECT_EQ(found("logout"), "idle");
    EXPECT_EQ(found("LOG OUT"), "idle");
    EXPECT_EQ(found("price"), "prices cost_warning");
    EXPECT_EQ(found("Earlier versions"), "versions") << "its whole name, though the topic of the keys has the words too";
    EXPECT_EQ(found("versions of files"), "");
    EXPECT_EQ(found("earlier"), "versions keys");
    EXPECT_EQ(found("deleted"), "trash deleted_vaults");
    EXPECT_EQ(found("r2"), "place");
    EXPECT_EQ(found("xyzzy"), "");
    EXPECT_EQ(found("  "), "");
    EXPECT_EQ(found("trash xyzzy"), "") << "every word has to fit";
}

TEST(SettingsChange, AsksOnlyWhatIsOpen) {
    const auto c = catalog();
    Picked p;
    EXPECT_EQ(shown::next(c, p), Step::Topic);
    p = {.topic = "deleted", .part = {}, .vault = {}};
    EXPECT_EQ(shown::next(c, p), Step::Part);
    p.part = "trash";
    EXPECT_EQ(shown::next(c, p), Step::Vault) << "one vault goes its own way";
    p.vault = shown::kAll;
    EXPECT_EQ(shown::next(c, p), Step::Question);

    // One setting in the topic, and one that no vault has of its own: both lists are skipped.
    p = {.topic = "links", .part = {}, .vault = {}};
    EXPECT_EQ(shown::next(c, p), Step::Question);
    EXPECT_EQ(p, (Picked{.topic = "links", .part = "links", .vault = shown::kAll}));
    // Only one vault can have a conflict.
    p = {.topic = {}, .part = "conflicts", .vault = {}};
    EXPECT_EQ(shown::next(c, p), Step::Question);
    EXPECT_EQ(p.vault, "7");
    // "Just one vault" begins with the vault, and offers what that one has.
    p = {.topic = change::kOneVault, .part = {}, .vault = {}};
    EXPECT_EQ(shown::next(c, p), Step::Vault);
    p.vault = "4";
    EXPECT_EQ(shown::next(c, p), Step::Part);
    const auto rows = shown::rows(c, p, Step::Part);
    ASSERT_EQ(rows.size(), 3u);
    EXPECT_EQ(rows.front().value, "Like the whole server: One day");

    // On a server with one vault that follows it, "all vaults" is no question.
    auto one = change::render({}, {{.id = 4, .name = "Documents", .parts = {{"trash", "Like the whole server: One day", false}}}});
    p = {.topic = {}, .part = "trash", .vault = {}};
    EXPECT_EQ(shown::next(one, p), Step::Question);
    EXPECT_EQ(p.vault, shown::kAll);
    // Without a vault there is none to ask about.
    const auto none = change::render({}, {});
    for (const auto& r : shown::rows(none, {}, Step::Topic)) EXPECT_NE(r.id, change::kOneVault);
    p = {.topic = {}, .part = "versions", .vault = {}};
    EXPECT_EQ(shown::next(none, p), Step::Vault);
    EXPECT_TRUE(shown::rows(none, p, Step::Vault).empty());
}

TEST(SettingsChange, SaysItInOneSentence) {
    const auto c = catalog();
    EXPECT_EQ(shown::sentence(c, {}), "I'd like to change …");
    EXPECT_EQ(shown::sentence(c, {.topic = "deleted", .part = "trash", .vault = shown::kAll}),
              "I'd like to change deleted files and vaults › how long files are kept › in all vaults › …");
    EXPECT_EQ(shown::sentence(c, {.topic = change::kOneVault, .part = "versions", .vault = "7"}),
              "I'd like to change just one vault › “Photos” › earlier versions › …");
    EXPECT_EQ(shown::sentence(c, {.topic = "links", .part = "links", .vault = shown::kAll}), "I'd like to change who may open links › …");
}

TEST(SettingsChange, ShowsListsAndWhatAChangeDoes) {
    const auto c = catalog();
    const auto vaults = shown::rows(c, {.topic = "deleted", .part = "trash", .vault = {}}, Step::Vault);
    ASSERT_EQ(vaults.size(), 3u);
    EXPECT_EQ(vaults[0].id, shown::kAll);
    const auto menu = shown::menu("For which vaults?", vaults);
    EXPECT_NE(menu.find("  1  All vaults without their own  One day\n"), std::string::npos) << menu;
    EXPECT_NE(menu.find("  3  Photos                        One week\n"), std::string::npos) << menu;

    const Picked photos{.topic = {}, .part = "trash", .vault = "7"};
    const auto text = shown::review(c, photos, {{"from", "One week"}, {"to", "2 hours"}, {"same", false}, {"gone", "3 files go."},
                                                {"effects", {"Works at once."}}});
    EXPECT_NE(text.find("Deleted files, Photos\n  One week → 2 hours\n  Works at once.\n\n  3 files go.\n"), std::string::npos) << text;
    EXPECT_NE(shown::review(c, photos, {{"from", "One week"}, {"to", "One week"}, {"same", true}, {"gone", nullptr}, {"effects", json::array()}})
                  .find("One week is set already."), std::string::npos);

    const auto all = shown::overview(c);
    for (const auto& p : change::parts()) EXPECT_NE(all.find("  " + p.name), std::string::npos) << p.id;
    EXPECT_NE(all.find("Each vault has its own"), std::string::npos);
}

}
