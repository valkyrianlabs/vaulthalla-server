// Packing (share/Package.hpp) over an invented vault, DB-free: what the picks come to, under which names, and what a
// package says about itself.
#include "fs/model/Directory.hpp"
#include "fs/model/File.hpp"
#include "ops/Error.hpp"
#include "share/Package.hpp"

#include <gtest/gtest.h>

#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace vh::test_packages {

using namespace vh::share;
using Paths = std::vector<std::string>;

constexpr uint32_t kVault = 7;

// A vault made of paths; a trailing slash makes a folder. Ids count up from 1 in the order they are written down.
struct FakeVault {
    std::map<uint32_t, std::shared_ptr<fs::model::Entry>> entries;
    std::map<uint32_t, std::vector<uint32_t>> children;
    std::map<std::string, uint32_t> ids{{"/", 0}};
    std::set<std::string> hidden, notToSend;

    explicit FakeVault(const Paths& paths) {
        for (const auto& given : paths) {
            const bool folder = given.ends_with('/');
            const auto path = folder ? given.substr(0, given.size() - 1) : given;
            const auto slash = path.rfind('/');
            const auto parent = ids.at(slash == 0 ? "/" : path.substr(0, slash));
            const auto id = static_cast<uint32_t>(ids.size());
            std::shared_ptr<fs::model::Entry> entry;
            if (folder) entry = std::make_shared<fs::model::Directory>();
            else entry = std::make_shared<fs::model::File>();
            entry->id = id;
            entry->vault_id = kVault;
            if (parent) entry->parent_id = static_cast<int32_t>(parent);
            entry->name = path.substr(slash + 1);
            entry->path = path;
            entry->size_bytes = 10;
            ids[path] = id;
            entries[id] = entry;
            children[parent].push_back(id);
        }
    }

    [[nodiscard]] PackSource source() const {
        return {
            .entry = [this](const uint32_t id) { return visible(id); },
            .children = [this](const PackSource::Entry& dir) {
                std::vector<PackSource::Entry> out;
                if (const auto it = children.find(dir->id); it != children.end())
                    for (const auto id : it->second)
                        if (auto entry = visible(id)) out.push_back(std::move(entry));
                return out;
            },
            .maySend = [this](const PackSource::Entry& entry) { return !notToSend.contains(entry->path.string()); }
        };
    }

    // "+/path" takes it in, "-/path" leaves it out.
    [[nodiscard]] std::vector<PackagePick> picks(const Paths& rules) const {
        std::vector<PackagePick> out;
        for (const auto& rule : rules) out.push_back({.entry_id = ids.at(rule.substr(1)), .include = rule[0] == '+'});
        return out;
    }
    [[nodiscard]] Paths packed(const Paths& rules, const std::size_t max = 1000) const {
        Paths out;
        for (const auto& member : pack(picks(rules), kVault, max, source())) out.push_back(member.path + (member.directory ? "/" : ""));
        return out;
    }

private:
    [[nodiscard]] PackSource::Entry visible(const uint32_t id) const {
        const auto it = entries.find(id);
        return it == entries.end() || hidden.contains(it->second->path.string()) ? nullptr : it->second;
    }
};

FakeVault films() {
    return FakeVault{{"/films/", "/films/1999/", "/films/1999/a.mkv", "/films/1999/raw/", "/films/1999/raw/a.dv",
                      "/films/1999/raw/keep.dv", "/films/b.mkv", "/other/", "/other/a.mkv", "/note.txt"}};
}

TEST(Packages, AFolderBringsWhatIsInItAndANearerPickDecides) {
    const auto vault = films();
    EXPECT_EQ(vault.packed({"+/films/1999"}), (Paths{"1999/", "1999/a.mkv", "1999/raw/", "1999/raw/a.dv", "1999/raw/keep.dv"}));
    EXPECT_EQ(vault.packed({"+/films/1999", "-/films/1999/raw"}), (Paths{"1999/", "1999/a.mkv"}));
    // Left out with one thing of it taken back in: its folder comes along, so the file is where one looks for it.
    EXPECT_EQ(vault.packed({"+/films/1999", "-/films/1999/raw", "+/films/1999/raw/keep.dv"}),
              (Paths{"1999/", "1999/a.mkv", "1999/raw/", "1999/raw/keep.dv"}));
}

TEST(Packages, PicksFromEverywhereShareTheTopWithoutOverwritingEachOther) {
    const auto vault = films();
    EXPECT_EQ(vault.packed({"+/films/1999/a.mkv", "+/other/a.mkv", "+/note.txt"}), (Paths{"a.mkv", "a (2).mkv", "note.txt"}));
    // Picked itself and by a folder above it: once.
    EXPECT_EQ(vault.packed({"+/other", "+/other/a.mkv"}), (Paths{"other/", "other/a.mkv"}));
    EXPECT_EQ(uniqueNames({{"A.txt", false}, {"a.TXT", false}, {"a (2).txt", false}, {"tar.gz", true}, {"tar.gz", true}, {".rc", false}, {".rc", false}}),
              (Paths{"A.txt", "a (2).TXT", "a (2) (2).txt", "tar.gz", "tar.gz (2)", ".rc", ".rc (2)"}));
}

TEST(Packages, AnyNameAFileCanHaveIsKept) {
    const Paths names{"/Oma's \"Film\" #1.mkv", "/100% & more + less.mkv", "/Größe – ünï.mkv", "/日本 旅行.mkv", "/🎄 Christmas?.mkv",
                      "/ leading and trailing .mkv", "/a;b=c,d.mkv"};
    const FakeVault vault{names};
    Paths rules, expected;
    for (const auto& name : names) {
        rules.push_back("+" + name);
        expected.push_back(name.substr(1));
    }
    EXPECT_EQ(vault.packed(rules), expected);
}

TEST(Packages, WhatMayNotBeSentIsRefusedAndWhatIsHiddenIsNotMentioned) {
    auto vault = films();
    vault.hidden = {"/films/1999/raw"};
    EXPECT_EQ(vault.packed({"+/films/1999"}), (Paths{"1999/", "1999/a.mkv"}));
    EXPECT_THROW((void)vault.packed({"+/films/1999/raw"}), ops::Invalid);

    vault.notToSend = {"/films/1999/a.mkv"};
    try {
        (void)vault.packed({"+/films"});
        FAIL() << "a file that may not be sent went in";
    } catch (const ops::Denied& e) {
        EXPECT_NE(std::string(e.what()).find("a.mkv"), std::string::npos) << e.what();
    }
    EXPECT_EQ(vault.packed({"+/films", "-/films/1999/a.mkv"}), (Paths{"films/", "films/1999/", "films/b.mkv"}));
}

TEST(Packages, NothingAndTooMuchAreRefused) {
    const FakeVault vault{{"/empty/", "/empty/deeper/", "/a", "/b", "/c"}};
    EXPECT_THROW((void)vault.packed({}), ops::Invalid);
    EXPECT_THROW((void)vault.packed({"+/empty"}), ops::Invalid);
    EXPECT_THROW((void)vault.packed({"-/a"}), ops::Invalid);
    EXPECT_THROW((void)vault.packed({"+/a", "+/b", "+/c"}, 2), ops::Invalid);
    EXPECT_NO_THROW((void)vault.packed({"+/a", "+/b"}, 2));
    EXPECT_THROW((void)pack(std::vector<PackagePick>(kMaxPackagePicks + 1, {.entry_id = 3}), kVault, 1000, vault.source()), ops::Invalid);
}

PackageContents::Member member(const std::string& path, const uint64_t size = 0) {
    std::shared_ptr<fs::model::File> file;
    if (!path.ends_with('/')) {
        file = std::make_shared<fs::model::File>();
        file->size_bytes = size;
    }
    return {.path = path.ends_with('/') ? path.substr(0, path.size() - 1) : path, .file = std::move(file)};
}

TEST(Packages, TheContentsAreToldByWhatIsAtTheTop) {
    PackageContents contents{.members = {member("films/"), member("films/a", 3), member("films/x/"), member("films/x/b", 4), member("n", 5)}};
    const auto items = contents.items();
    ASSERT_EQ(items.size(), 2u);
    EXPECT_EQ(items[0].name, "films");
    EXPECT_TRUE(items[0].directory);
    EXPECT_EQ(items[0].files, 2u);
    EXPECT_EQ(items[0].size_bytes, 7u);
    EXPECT_FALSE(items[1].directory);
    EXPECT_EQ(contents.files(), 3u);
    EXPECT_EQ(contents.bytes(), 12u);
    EXPECT_EQ(contents.single(), nullptr);
    EXPECT_EQ(contents.filename("For Oma"), "For Oma.zip");
    EXPECT_EQ(contents.filename("Trip 1/2"), "Trip 1-2.zip");

    const PackageContents one{.members = {member("Christmas 1999.mkv", 9)}};
    ASSERT_NE(one.single(), nullptr);
    EXPECT_EQ(one.filename("For Oma"), "Christmas 1999.mkv");
}

TEST(Packages, TheStateIsOneOfFive) {
    Package package;
    package.link = std::make_shared<Link>();
    auto& link = *package.link;
    link.disabled_at = 100;
    EXPECT_EQ(package.state(1000), PackageState::Draft);
    package.published_at = 200;
    EXPECT_EQ(package.state(1000), PackageState::Paused);
    link.disabled_at.reset();
    EXPECT_EQ(package.state(1000), PackageState::Active);
    link.expires_at = 900;
    EXPECT_EQ(package.state(1000), PackageState::Expired);
    link.revoked_at = 950;
    EXPECT_EQ(package.state(1000), PackageState::Ended);
}

}
