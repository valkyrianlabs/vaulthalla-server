// Which of a bucket's keys a request is shown (protocols::s3::KeyView) and the pages made of them (pageOf), without a
// database: accounts as role judges (rbac::fs::tree::judgeFor, the evaluator the server decides with), a bucket as a
// sorted set of keys. The same over the router, real vaults and gateway keys: test_s3_gateway_visibility.cpp.

#include "../helpers/s3_listing.hpp"

#include "protocols/s3/KeyView.hpp"
#include "rbac/fs/glob/model/Pattern.hpp"
#include "rbac/permission/Override.hpp"
#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/role/Vault.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace vh::test_s3_key_view {

using db::query::s3::ObjectListParams;
using db::query::s3::ObjectListResult;
using protocols::s3::KeyView;
using rbac::permission::OverrideOpt;
using Role = rbac::role::Vault;
using Keys = std::vector<std::string>;

const std::vector<std::string> kSeeing{"vault.fs.files.preview", "vault.fs.files.download", "vault.fs.directories.list"};

std::shared_ptr<Role> with(Role role, const std::vector<std::string>& permissions, const Keys& patterns,
                           const OverrideOpt effect) {
    for (const auto& pattern : patterns)
        for (const auto& permission : permissions) {
            rbac::permission::Override rule;
            rule.permission.qualified_name = permission;
            rule.effect = effect;
            rule.pattern = rbac::fs::glob::model::Pattern::make(pattern);
            role.fs.overrides.push_back(std::move(rule));
        }
    return std::make_shared<Role>(std::move(role));
}

void addRole(KeyView& view, const std::shared_ptr<Role>& role, const bool owner = false) {
    view.add(rbac::fs::tree::judgeFor({.own = &role->fs}), owner, role);
}

KeyView viewBy(const std::shared_ptr<Role>& role) {
    KeyView view;
    addRole(view, role);
    return view;
}

// Sees /Open and nothing else.
std::shared_ptr<Role> allowList() { return with(Role::ImplicitDeny(), kSeeing, {"/Open", "/Open/**"}, OverrideOpt::ALLOW); }
// Sees everything but /Secret.
std::shared_ptr<Role> denyList() { return with(Role::Reader(), kSeeing, {"/Secret", "/Secret/**"}, OverrideOpt::DENY); }

// A bucket of these keys, read as Gateway::listObjectStates reads one, counting the reads and the keys they gave.
struct Bucket {
    std::set<std::string> keys;
    std::size_t reads{};
    std::size_t rows{};

    explicit Bucket(const Keys& k) : keys(k.begin(), k.end()) {}

    ObjectListResult operator()(const ObjectListParams& wanted) {
        EXPECT_FALSE(wanted.delimiter) << "roll-up is the reader's";
        ++reads;
        ObjectListResult out;
        const auto from = std::max(wanted.prefix, wanted.from.value_or(""));
        for (auto it = keys.lower_bound(from); it != keys.end() && it->starts_with(wanted.prefix); ++it) {
            if (wanted.after && *it <= *wanted.after) continue;
            if (out.objects.size() == std::min(wanted.max_keys, 1000u)) {
                out.is_truncated = true;
                out.next_after = out.objects.back().object_key;
                break;
            }
            db::query::s3::ObjectState object;
            object.object_key = *it;
            out.objects.push_back(std::move(object));
        }
        rows += out.objects.size();
        return out;
    }
};

struct Pages {
    Keys items;       // every page's keys and common prefixes, in order
    Keys positions;   // what the truncated pages handed back to resume from
    std::size_t count{};
};

Pages paginate(Bucket& bucket, KeyView& view, ObjectListParams asked) {
    Pages out;
    for (;;) {
        const auto page = protocols::s3::pageOf(asked, view, [&](const ObjectListParams& w) { return bucket(w); });
        ++out.count;
        Keys items;
        for (const auto& object : page.objects) items.push_back(object.object_key);
        items.insert(items.end(), page.common_prefixes.begin(), page.common_prefixes.end());
        std::ranges::sort(items);
        EXPECT_LE(items.size(), asked.max_keys);
        out.items.insert(out.items.end(), items.begin(), items.end());
        EXPECT_EQ(page.is_truncated, page.next_after.has_value());
        if (!page.is_truncated || !page.next_after) return out;
        EXPECT_EQ(items.size(), asked.max_keys) << "a page before the last is full";
        EXPECT_EQ(*page.next_after, items.back()) << "a page resumes after the last thing it showed";
        out.positions.push_back(*page.next_after);
        asked.after = page.next_after;
        if (out.count > 5000) {
            ADD_FAILURE() << "endless";
            return out;
        }
    }
}

// Names chosen around the bytes next to '/' ('.' and '0'), where stepping over a folder could lose or show a key.
const Keys kTree{"Aside/x", "Open.txt", "Open/", "Open/a.txt", "Open/deep/b.txt", "Open/deep/c.txt", "Open/deep/er/d.txt",
                 "Open0", "Secret", "Secret-notes.txt", "Secret.txt", "Secret/", "Secret/deep/x.txt", "Secret/deep/y/",
                 "Secret/plan.txt", "Secret0.txt", "Secrets/z.txt", "top.txt"};

Keys under(const Keys& keys, const std::string& folder) {
    Keys out;
    std::ranges::copy_if(keys, std::back_inserter(out), [&](const auto& key) { return key.starts_with(folder); });
    return out;
}
Keys without(Keys keys, const std::string& folder) {
    std::erase_if(keys, [&](const auto& key) { return key.starts_with(folder); });
    return keys;
}

// Every page size, prefix and delimiter gives what a bucket holding only `seen` would give.
void expectOnly(const std::shared_ptr<Role>& role, const Keys& bucketKeys, const Keys& seen) {
    for (const std::string delimiter : {"", "/", "e", "/deep"})
        for (const std::string prefix : {"", "Open", "Open/", "Open/deep/", "Sec", "Secret", "Secret/", "Secret/deep/", "x"})
            for (const uint32_t maxKeys : {1u, 2u, 3u, 7u, 1000u}) {
                SCOPED_TRACE("delimiter '" + delimiter + "' prefix '" + prefix + "' max " + std::to_string(maxKeys));
                Bucket bucket(bucketKeys);
                auto view = viewBy(role);
                ObjectListParams asked;
                asked.prefix = prefix;
                if (!delimiter.empty()) asked.delimiter = delimiter;
                asked.max_keys = maxKeys;
                const auto pages = paginate(bucket, view, asked);
                const auto expected = test::s3listing::expectedItems(seen, prefix, delimiter);
                EXPECT_EQ(pages.items, expected);
                EXPECT_EQ(pages.count, std::max<std::size_t>(1, (expected.size() + maxKeys - 1) / maxKeys))
                    << "no page more than the keys seen need: another would tell that something was left out";
            }
}

TEST(S3KeyViewTest, AnAllowListListsItsFolderAndNothingElse) {
    expectOnly(allowList(), kTree, under(kTree, "Open/"));
}

TEST(S3KeyViewTest, ADenyListListsEverythingButItsFolder) {
    auto seen = without(kTree, "Secret/");
    std::erase(seen, "Secret");   // a rule goes by path: an object of the folder's very name is under it too
    expectOnly(denyList(), kTree, seen);
}

TEST(S3KeyViewTest, WithNoRuleThePagesAreThoseOfTheWholeBucket) {
    expectOnly(std::make_shared<Role>(Role::Reader()), kTree, kTree);
}

// What hides a key, folder by folder.
TEST(S3KeyViewTest, AFolderThatIsClosedClosesEverythingBelowIt) {
    using Hidden = std::optional<std::string>;
    // Only the folder itself is denied: by its own path every file in it would pass, but no walk gets there.
    auto folder = viewBy(with(Role::Reader(), {"vault.fs.directories.list"}, {"/a/private"}, OverrideOpt::DENY));
    EXPECT_EQ(folder.hiddenBy("a/private/deep/x"), Hidden{"a/private/"});
    EXPECT_EQ(folder.hiddenBy("a/private/"), Hidden{"a/private/"}) << "its directory marker";
    EXPECT_EQ(folder.hiddenBy("a/privately"), Hidden{});
    EXPECT_EQ(folder.hiddenBy("a/x"), Hidden{});

    // One file denied hides that file alone, also where a wildcard names it.
    auto file = viewBy(with(Role::Reader(), {"vault.fs.files.preview", "vault.fs.files.download"},
                            {"/a/one.txt", "/**/two.txt"}, OverrideOpt::DENY));
    EXPECT_EQ(file.hiddenBy("a/one.txt"), Hidden{"a/one.txt"});
    EXPECT_EQ(file.hiddenBy("a/one.txt.bak"), Hidden{});
    EXPECT_EQ(file.hiddenBy("b/c/two.txt"), Hidden{"b/c/two.txt"});
    EXPECT_EQ(file.hiddenBy("b/c/three.txt"), Hidden{});

    // A download right shows a file that may not be previewed, as in the mount.
    auto download = viewBy(with(Role::Reader(), {"vault.fs.files.preview"}, {"/a/**"}, OverrideOpt::DENY));
    EXPECT_EQ(download.hiddenBy("a/x"), Hidden{});

    // An allow deep in a hidden tree opens the way to it and nothing beside the way.
    auto deep = viewBy(with(Role::ImplicitDeny(), kSeeing, {"/a/b/c", "/a/b/c/**"}, OverrideOpt::ALLOW));
    EXPECT_EQ(deep.hiddenBy("a/b/c/x"), Hidden{});
    EXPECT_EQ(deep.hiddenBy("a/b/x"), Hidden{"a/b/x"});
    EXPECT_EQ(deep.hiddenBy("a/z/x"), Hidden{"a/z/"});
    EXPECT_EQ(deep.hiddenBy("top"), Hidden{"top"});
}

// The order keys are asked in decides what it costs, never what is answered.
TEST(S3KeyViewTest, AnswersDoNotDependOnTheOrderOfTheQuestions) {
    auto keys = kTree;
    for (int round = 0; round < 40; ++round) {
        std::ranges::rotate(keys, keys.begin() + 5);
        if (round % 7 == 0) std::ranges::reverse(keys);
        for (const auto& role : {allowList(), denyList()}) {
            auto shared = viewBy(role);
            for (const auto& key : keys) {
                auto fresh = viewBy(role);
                EXPECT_EQ(shared.hiddenBy(key), fresh.hiddenBy(key)) << key;
            }
        }
    }
}

TEST(S3KeyViewTest, EveryPartyHasToLetAKeyThrough) {
    KeyView view;
    addRole(view, denyList());                                                                     // the principal
    addRole(view, with(Role::ImplicitDeny(), kSeeing, {"/Open", "/Open/**", "/Secret", "/Secret/**"}, OverrideOpt::ALLOW));
    EXPECT_FALSE(view.hiddenBy("Open/a.txt"));
    EXPECT_TRUE(view.hiddenBy("Secret/plan.txt")) << "the key's role can't widen its principal's";
    EXPECT_TRUE(view.hiddenBy("top.txt")) << "nor the principal's the key's";
    EXPECT_EQ(view.under("Secret/"), KeyView::Under::Nothing);
    EXPECT_EQ(view.under("Aside/"), KeyView::Under::Nothing);

    EXPECT_FALSE(KeyView{}.opensRoot()) << "nobody's rules let nothing through";
    EXPECT_TRUE(KeyView{}.hiddenBy("x"));
}

// readdir shows a vault's owner every entry of a folder they may list.
TEST(S3KeyViewTest, AnOwnerIsShownWhatTheFoldersTheyMayListHold) {
    const auto role = with(Role::Reader(), kSeeing, {"/a/x", "/a/closed"}, OverrideOpt::DENY);
    KeyView owner;
    addRole(owner, role, true);
    EXPECT_FALSE(owner.hiddenBy("a/x"));
    EXPECT_EQ(owner.hiddenBy("a/closed/y"), std::optional<std::string>{"a/closed/"});
    EXPECT_TRUE(viewBy(role).hiddenBy("a/x"));
}

// Keys only a provider can hold: judged as the vault path they stand for, or not shown at all.
TEST(S3KeyViewTest, AKeySpelledAroundARuleIsStillUnderIt) {
    auto view = viewBy(denyList());
    for (const std::string key : {"Secret//plan.txt", "./Secret/plan.txt", "/Secret/plan.txt", "Secret/./plan.txt",
                                  "Open/../Secret/plan.txt", "Open/..", "..", "/", "//", "."})
        EXPECT_EQ(view.hiddenBy(key), std::optional<std::string>{key}) << key;
    EXPECT_FALSE(view.hiddenBy("Open//a.txt"));

    expectOnly(denyList(), {"Open//a", "Secret//a", "Secret/b", "a/../Secret/c", "z"}, {"Open//a", "z"});
}

TEST(S3KeyViewTest, WhatIsKnownOfAPrefixWithoutReadingAKey) {
    using Under = KeyView::Under;
    EXPECT_EQ(viewBy(std::make_shared<Role>(Role::Reader())).under(""), Under::Everything);
    EXPECT_EQ(viewBy(std::make_shared<Role>(Role::ImplicitDeny())).under(""), Under::Nothing);
    // Folders without files: what is seen is known key by key only.
    auto foldersOnly = Role::ImplicitDeny();
    foldersOnly.fs.directories = Role::Reader().fs.directories;
    EXPECT_EQ(viewBy(std::make_shared<Role>(foldersOnly)).under(""), Under::Some);

    const auto deny = denyList(), allow = allowList();
    EXPECT_EQ(viewBy(deny).under(""), Under::Some);
    EXPECT_EQ(viewBy(deny).under("Sec"), Under::Some) << "the prefix ends inside a name of the root";
    EXPECT_EQ(viewBy(deny).under("Open/deep/"), Under::Everything) << "no rule reaches it";
    EXPECT_EQ(viewBy(deny).under("Secret/"), Under::Nothing);
    EXPECT_EQ(viewBy(deny).under("Secret/deep/na"), Under::Nothing);
    EXPECT_EQ(viewBy(deny).under("Open/../Secret/"), Under::Some) << "each key there is judged, and refused";
    EXPECT_EQ(viewBy(allow).under("Open/"), Under::Some);
    EXPECT_EQ(viewBy(allow).under("Aside/"), Under::Nothing);
}

TEST(S3KeyViewTest, StartAfterAndMarkersMayNameAnything) {
    for (const std::string delimiter : {"", "/"})
        for (const std::string after : {"Open/", "Open/deep/", "Open/deep/b.txt", "Secret", "Secret/", "Secret/plan.txt",
                                        "Secret/zzz", "nowhere", "~"}) {
            SCOPED_TRACE("after '" + after + "' delimiter '" + delimiter + "'");
            const auto seen = without(kTree, "Secret");
            const Keys denied{"/Secret", "/Secret/**", "/Secret*", "/Secret*/**"};
            Bucket bucket(kTree), only(seen);
            auto view = viewBy(with(Role::Reader(), kSeeing, denied, OverrideOpt::DENY));
            auto everything = viewBy(std::make_shared<Role>(Role::Reader()));
            ObjectListParams asked;
            asked.after = after;
            if (!delimiter.empty()) asked.delimiter = delimiter;
            asked.max_keys = 2;
            const auto got = paginate(bucket, view, asked), want = paginate(only, everything, asked);
            EXPECT_EQ(got.items, want.items);
            EXPECT_EQ(got.positions, want.positions);
        }
}

TEST(S3KeyViewTest, NothingIsAskedForNothing) {
    Bucket bucket(kTree);
    auto view = viewBy(denyList());
    ObjectListParams asked;
    asked.max_keys = 0;
    const auto page = protocols::s3::pageOf(asked, view, [&](const ObjectListParams& w) { return bucket(w); });
    EXPECT_TRUE(page.objects.empty());
    EXPECT_FALSE(page.is_truncated);
    EXPECT_EQ(bucket.reads, 0u);
}

// The cost: a hidden folder, or one listed as a common prefix, is stepped over in one read whatever it holds.
TEST(S3KeyViewTest, LargeFoldersAreSteppedOverNotRead) {
    Keys keys{"Open/a", "zz"};
    for (int folder = 0; folder < 20; ++folder)
        for (int i = 0; i < 20000; ++i)
            keys.push_back("H" + std::to_string(100 + folder) + "/" + std::to_string(100000 + i));
    for (int i = 0; i < 20000; ++i) keys.push_back("Open/big/" + std::to_string(100000 + i));
    Bucket bucket(keys);

    auto view = viewBy(allowList());
    ObjectListParams asked;
    asked.delimiter = "/";
    EXPECT_EQ(paginate(bucket, view, asked).items, Keys{"Open/"});
    EXPECT_LE(bucket.reads, 25u);
    EXPECT_LE(bucket.rows, 4000u) << "of " << keys.size();

    bucket.reads = bucket.rows = 0;
    asked.prefix = "Open/";
    auto again = viewBy(allowList());
    EXPECT_EQ(paginate(bucket, again, asked).items, (Keys{"Open/a", "Open/big/"}));
    EXPECT_LE(bucket.reads, 2u);

    // Many small hidden folders are read many at a time.
    Keys small;
    for (int folder = 0; folder < 5000; ++folder)
        for (int i = 0; i < 4; ++i) small.push_back("H" + std::to_string(10000 + folder) + "/" + std::to_string(i));
    small.emplace_back("Open/a");
    Bucket many(small);
    auto third = viewBy(allowList());
    EXPECT_EQ(paginate(many, third, {}).items, Keys{"Open/a"});
    EXPECT_LE(many.reads, 25u);
}

TEST(S3KeyViewTest, TheTextPastAPrefixIsTheNextInByteOrder) {
    using protocols::s3::pastEverythingUnder;
    using Text = std::optional<std::string>;
    EXPECT_EQ(pastEverythingUnder("a/b/"), Text{"a/b0"});
    EXPECT_EQ(pastEverythingUnder("a\x7F"), Text{"a\xC2\x80"});
    EXPECT_EQ(pastEverythingUnder("\xC3\xA9"), Text{"\xC3\xAA"});                       // é
    EXPECT_EQ(pastEverythingUnder("\xDF\xBF"), Text{"\xE0\xA0\x80"});                   // U+07FF
    EXPECT_EQ(pastEverythingUnder("\xED\x9F\xBF"), Text{"\xEE\x80\x80"});               // over the surrogates
    EXPECT_EQ(pastEverythingUnder("\xEF\xBF\xBF"), Text{"\xF0\x90\x80\x80"});           // U+FFFF
    EXPECT_EQ(pastEverythingUnder("a\xF4\x8F\xBF\xBF"), Text{"b"});                     // nothing after U+10FFFF
    EXPECT_EQ(pastEverythingUnder("\xF4\x8F\xBF\xBF"), Text{});
    EXPECT_EQ(pastEverythingUnder(""), Text{});
    for (const auto& key : test::s3listing::trickyKeys()) {
        const auto past = pastEverythingUnder(key);
        ASSERT_TRUE(past) << key;
        EXPECT_GT(*past, key + "\xF4\x8F\xBF\xBF\xF4\x8F\xBF\xBF");
        EXPECT_FALSE(past->starts_with(key));
    }
}

}
