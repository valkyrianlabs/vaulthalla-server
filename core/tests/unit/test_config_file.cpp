// config.yaml as text (config/File.hpp): a saved setting changes that value and leaves every other byte alone, and a
// write that fails or is cut off never leaves half a file.

#include "config/File.hpp"

#include <gtest/gtest.h>

#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace vh::test_config_file {

namespace fs = std::filesystem;
namespace file = config::file;
using file::Change;

Change set(std::vector<std::string> path, const std::string& yaml) { return {std::move(path), YAML::Load(yaml)}; }
Change drop(std::vector<std::string> path) { return {std::move(path), std::nullopt}; }

std::vector<std::string> lines(const std::string& text) {
    std::vector<std::string> out;
    std::istringstream in(text);
    for (std::string line; std::getline(in, line);) out.push_back(line);
    return out;
}

TEST(ConfigFileText, AValueChangesAndItsCommentStaysInItsColumn) {
    const std::string text = "# top\na:\n  b: 30        # why\n  c: x\n\n\n#d:\n#  e: 1\n";
    EXPECT_EQ(file::apply(text, {set({"a", "b"}, "1440")}), "# top\na:\n  b: 1440      # why\n  c: x\n\n\n#d:\n#  e: 1\n");
    EXPECT_EQ(file::apply("a: 1 # why\n", {set({"a"}, "100000")}), "a: 100000 # why\n");
    EXPECT_EQ(file::apply("a: b#c   # why\n", {set({"a"}, "d")}), "a: d     # why\n");
    EXPECT_EQ(file::apply("a: 1", {set({"a"}, "2")}), "a: 2") << "no newline is added at the end";
    EXPECT_EQ(file::apply("a: 1\r\nb: 2 # x\r\n", {set({"a"}, "9"), set({"b"}, "3")}), "a: 9\r\nb: 3 # x\r\n");
    EXPECT_EQ(file::apply("\xEF\xBB\xBF" "a: 1\n", {set({"a"}, "2")}), "\xEF\xBB\xBF" "a: 2\n");
}

TEST(ConfigFileText, QuotesAreKeptAndAddedOnlyWhereYamlNeedsThem) {
    EXPECT_EQ(file::apply("a: \"0.1\"  # x\n", {set({"a"}, "'0.2'")}), "a: \"0.2\"  # x\n");
    EXPECT_EQ(file::apply("a: 'it''s # not a comment'\n", {set({"a"}, "\"isn't\"")}), "a: 'isn''t'\n");
    EXPECT_EQ(file::apply("a: \"\"        # x\n", {set({"a"}, "vault.example.com")}), "a: \"vault.example.com\" # x\n");
    for (const std::string value : {"a: b", "x # y", "", "- x", "null", "~", "[a", "tab\there", "two\nlines", " pad "}) {
        const Change change{{"a", "b"}, YAML::Node(value)};
        const auto out = YAML::Load(file::apply("a:\n  b: plain   # x\n  c: 1\n", {change}));
        EXPECT_EQ(out["a"]["b"].as<std::string>(), value);
        EXPECT_EQ(out["a"]["c"].as<int>(), 1);
    }
}

TEST(ConfigFileText, AKeyWithoutAValueGetsOneAndLosesIt) {
    const std::string text = "p:\n  source:                 # one | two\n  next: 1\n";
    const auto chosen = file::apply(text, {set({"p", "source"}, "one")});
    EXPECT_EQ(chosen, "p:\n  source: one             # one | two\n  next: 1\n");
    EXPECT_EQ(file::apply(chosen, {set({"p", "source"}, "~")}), text);
    EXPECT_EQ(file::apply("a: ~\n", {set({"a"}, "1")}), "a: 1\n");
}

TEST(ConfigFileText, AMissingKeyJoinsItsSectionBehindTheCommentsThatBelongThere) {
    EXPECT_EQ(file::apply("db:\n  host: x\n  pool: 24     # at least\n               # this many\n\n\n# === next\nn: 1\n",
                          {set({"db", "port"}, "5432")}),
              "db:\n  host: x\n  pool: 24     # at least\n               # this many\n  port: 5432\n\n\n# === next\nn: 1\n");
    EXPECT_EQ(file::apply("v:\n    s:\n        k: 1\n    # about t\n    t: 2\n", {set({"v", "s", "n"}, "3")}),
              "v:\n    s:\n        k: 1\n        n: 3\n    # about t\n    t: 2\n");
    EXPECT_EQ(file::apply("a: 1", {set({"b", "c", "d"}, "2")}), "a: 1\n\nb:\n  c:\n    d: 2\n") << "a section of its own";
    EXPECT_EQ(file::apply("", {set({"b", "c"}, "2")}), "b:\n  c: 2\n");
    EXPECT_EQ(file::apply("# only a comment\n", {set({"b"}, "2")}), "# only a comment\n\nb: 2\n");
}

TEST(ConfigFileText, EmptyAndOneLineSections) {
    EXPECT_EQ(file::apply("a: {}   # none\nb: 1\n", {set({"a", "k"}, "2")}), "a:   # none\n  k: 2\nb: 1\n");
    EXPECT_EQ(file::apply("a:\n#  k: 1\nb: 1\n", {set({"a", "x", "k"}, "2")}), "a:\n  x:\n    k: 2\n#  k: 1\nb: 1\n");
    EXPECT_EQ(file::apply("a: {k: 1, l: \"x, y\"}  # c\n", {set({"a", "k"}, "2")}), "a: {k: 2, l: \"x, y\"}  # c\n");
    EXPECT_EQ(file::apply("a: {k: 1, l: 2}\n", {drop({"a", "l"})}), "a: {k: 1}\n");
}

TEST(ConfigFileText, ListsKeepTheirFormAndTheItemsThatStay) {
    EXPECT_EQ(file::apply("a:\n  f: [\"x*\", y]   # c\n", {set({"a", "f"}, "[y, z]")}), "a:\n  f: [y, z]      # c\n");
    EXPECT_EQ(file::apply("f: [a,   # one\n    b]\ng: 1\n", {set({"f"}, "[c]")}), "f: [c]\ng: 1\n");
    const std::string block = "r:\n  alerts:   # who\n    - a@example.com   # first\n    # - old@example.com\n"
                              "    - b@example.com\n  weekly: []\n";
    EXPECT_EQ(file::apply(block, {set({"r", "alerts"}, "[a@example.com, c@example.com, b@example.com]")}),
              "r:\n  alerts:   # who\n    - a@example.com   # first\n    - c@example.com\n    # - old@example.com\n"
              "    - b@example.com\n  weekly: []\n");
    EXPECT_EQ(file::apply(block, {set({"r", "alerts"}, "[b@example.com]")}),
              "r:\n  alerts:   # who\n    # - old@example.com\n    - b@example.com\n  weekly: []\n");
    EXPECT_EQ(file::apply(block, {set({"r", "alerts"}, "[]")}),
              "r:\n  alerts: [] # who\n    # - old@example.com\n  weekly: []\n");
    EXPECT_EQ(file::apply("l:\n- a\n- b", {set({"l"}, "[a, b, c]")}), "l:\n- a\n- b\n- c\n") << "items at the key's column";
    EXPECT_EQ(file::apply("p: []  # e.g.\n", {set({"p"}, "[{host: h, port: 1}]")}), "p: [{host: h, port: 1}] # e.g.\n");
}

TEST(ConfigFileText, ARemovedKeyTakesOnlyItsOwnLines) {
    EXPECT_EQ(file::apply("a:\n  # about b\n  b: 1  # x\n  c:\n    d: 1\n    e: 2\n\n  f: 3\n", {drop({"a", "c"})}),
              "a:\n  # about b\n  b: 1  # x\n\n  f: 3\n");
    EXPECT_EQ(file::apply("a: 1\n", {drop({"b", "c"})}), "a: 1\n");
}

// <key>_bytes wins over <key>_mb when the file is read (config_yaml.hpp), so that is the one to change.
// Sizes had other names that count in 1024 (config_yaml.hpp). One that is changed gets the new name in its line.
TEST(ConfigFileText, AChangedSizeGetsItsNewNameWhereTheOldOneWas) {
    const auto change = [](const std::string& text, const std::string& key, const std::string& value) {
        const auto out = file::apply(text, {set({"a", key}, value)});
        const auto now = YAML::Load(out);
        EXPECT_EQ(now["a"][key].as<std::string>(), value) << out;
        return out;
    };
    EXPECT_EQ(change("a:\n  x: 1\n  max_size_mb: 10240      # 10 GB\n  y: 2\n", "max_size", "20GB"),
              "a:\n  x: 1\n  max_size: 20GB          # 10 GB\n  y: 2\n");
    EXPECT_EQ(change("a:\n  max_size_bytes: 1000 # b\n", "max_size", "2MB"), "a:\n  max_size: 2MB        # b\n");
    EXPECT_EQ(change("a:\n  rotate_max_size: '50M'\n", "rotate_size", "60MB"), "a:\n  rotate_size: '60MB'\n");
    EXPECT_EQ(change("a:\n  \"max_retained_logs_size\": 1G\n", "max_total_size", "2GB"), "a:\n  max_total_size: 2GB\n");
    EXPECT_EQ(change("a:\n  s_mb: 1\n  # why\n  s_bytes: 5 # b\n  y: 2\n", "s", "2MB"), "a:\n  # why\n  s: 2MB     # b\n  y: 2\n");
    EXPECT_EQ(change("a:\n  s_bytes: 5\n  s_mb: 1\n", "s", "2MB"), "a:\n  s: 2MB\n") << "both old names";
    EXPECT_EQ(change("a:\n  s_mb: 1\n  s: 3MB\n", "s", "2MB"), "a:\n  s_mb: 1\n  s: 2MB\n") << "the new one counts already";
    EXPECT_EQ(change("a: {s_mb: 1}\n", "s", "2MB"), "a: {s_mb: 1, s: 2MB}\n") << "and wins";
    EXPECT_EQ(change("b:\n  s_mb: 1\n", "s", "2MB"), "b:\n  s_mb: 1\n\na:\n  s: 2MB\n") << "somebody else's";
}

TEST(ConfigFileText, WhatItCannotEditIsRefusedAndNamed) {
    for (const std::string text : {"a: &x\n  k: 1\nb: *x\n", "x: 1\nb: {k: !!str 1}\n", "b:\n  k: |\n    two\n    lines\n",
                                   "b:\n  k: two\n    lines\n", "{b: {k: 1}}\n", "b: text\n"}) {
        try {
            const auto out = file::apply(text, {set({"b", "k"}, "2")});
            const auto now = YAML::Load(out);
            EXPECT_EQ(now["b"]["k"].as<std::string>(), "2") << text;
            const auto rest = file::changes(YAML::Load(text), now);
            EXPECT_EQ(rest.size(), 1u) << "something else changed in:\n" << text << "\nnow:\n" << out;
        } catch (const file::SaveError& e) {
            EXPECT_NE(std::string(e.what()).find("b.k"), std::string::npos) << e.what();
        }
    }
    EXPECT_THROW((void)file::apply("a: &x\n  k: 1\nb: *x\n", {set({"b", "k"}, "2")}), file::SaveError)
        << "changing the alias would change a as well";
}

// ---- The write ----

class ConfigFileWrite : public ::testing::Test {
protected:
    void SetUp() override {
        root = fs::temp_directory_path() / ("vh-config-file-" + std::to_string(::getpid()));
        fs::create_directories(root / "state");
        path = root / "config.yaml";
        journal = root / "state" / ".config-save";
        std::ofstream(path) << was;
    }
    void TearDown() override {
        file::setWriteHookForTesting(nullptr);
        fs::permissions(path, fs::perms::owner_all);
        fs::remove_all(root);
    }
    // Runs replace() in a process of its own that ends at `step` of the write, as a crash would.
    void dieAt(const int step, const std::string& to) {
        static int at = 0;
        at = step;
        const auto child = ::fork();
        ASSERT_GE(child, 0);
        if (child == 0) {
            file::setWriteHookForTesting([](const int n) { if (n == at) ::_exit(7); });
            try { file::replace(path, was, to, journal); } catch (...) { ::_exit(1); }
            ::_exit(0);
        }
        int status = 0;
        ASSERT_EQ(::waitpid(child, &status, 0), child);
        ASSERT_TRUE(WIFEXITED(status));
        ASSERT_EQ(WEXITSTATUS(status), 7);
    }

    // Longer than a disk sector, so that a cut-off write can leave some of each.
    std::string was = "a: 1\n# " + std::string(1500, 'x') + "\nb: 2\n";
    std::string longer = "a: 100\n# " + std::string(1500, 'x') + "\nb: 2\nc: 3\n# " + std::string(900, 'y') + "\n";
    std::string shorter = "a: 100\nb: 2\n";
    fs::path root, path, journal;
};

TEST_F(ConfigFileWrite, KeepsOwnerModeAndSymlink) {
    ASSERT_EQ(::chmod(path.c_str(), 0640), 0);
    struct stat before {};
    ASSERT_EQ(::stat(path.c_str(), &before), 0);
    const auto link = root / "link.yaml";
    fs::create_symlink(path, link);
    file::replace(link, was, longer, journal);
    EXPECT_EQ(file::read(path), longer);
    EXPECT_TRUE(fs::is_symlink(link));
    struct stat after {};
    ASSERT_EQ(::stat(path.c_str(), &after), 0);
    EXPECT_EQ(after.st_mode, before.st_mode);
    EXPECT_EQ(after.st_ino, before.st_ino);
    EXPECT_FALSE(fs::exists(journal));
    file::replace(path, longer, shorter, journal);
    EXPECT_EQ(file::read(path), shorter);
}

// The default Linux install: the file is the daemon's, the directory is root's.
TEST_F(ConfigFileWrite, WorksWhereNothingCanBeCreatedBesideTheFile) {
    fs::permissions(root, fs::perms::owner_read | fs::perms::owner_exec);
    EXPECT_NO_THROW(file::replace(path, was, longer, journal));
    fs::permissions(root, fs::perms::owner_all);
    EXPECT_EQ(file::read(path), longer);
}

TEST_F(ConfigFileWrite, ACrashAtAnyStepEndsInTheOldFile) {
    for (const auto* to : {&longer, &shorter}) {
        for (int step = 1; step <= 3; ++step) {
            dieAt(step, *to);
            EXPECT_TRUE(fs::exists(journal));
            const auto left = file::read(path);
            EXPECT_EQ(file::recover(path, journal), left != was && left != *to) << "step " << step;
            const auto text = file::read(path);
            EXPECT_TRUE(text == was || text == *to) << "step " << step;
            EXPECT_FALSE(fs::exists(journal));
            std::ofstream(path) << was;
        }
    }
}

// Power loss: some sectors reached the disk and others didn't, in any order.
TEST_F(ConfigFileWrite, AFileOfMixedSectorsIsPutBack) {
    dieAt(1, longer);
    auto torn = longer;
    torn.replace(512, 512, was.substr(512, 512));
    torn.replace(2048, torn.size() - 2048, torn.size() - 2048, '\0');
    std::ofstream(path) << torn;
    EXPECT_TRUE(file::recover(path, journal));
    EXPECT_EQ(file::read(path), was);
}

TEST_F(ConfigFileWrite, AFileSomebodyRepairedIsLeftAlone) {
    dieAt(2, longer);
    std::ofstream(path) << "a: 7\n";
    EXPECT_FALSE(file::recover(path, journal));
    EXPECT_EQ(file::read(path), "a: 7\n");
    EXPECT_FALSE(fs::exists(journal));
    EXPECT_FALSE(file::recover(path, journal)) << "nothing to do without a journal";
}

// A full disk, as a limit on how large a file may get: SIGXFSZ ignored, write() fails like on a full disk.
TEST_F(ConfigFileWrite, AFailedWriteLeavesTheOldFile) {
    const auto child = ::fork();
    ASSERT_GE(child, 0);
    if (child == 0) {
        std::signal(SIGXFSZ, SIG_IGN);
        // The journal still fits; what the file grows by doesn't.
        file::setWriteHookForTesting([](const int n) {
            const rlimit small{1600, 1600};
            if (n == 1) (void)::setrlimit(RLIMIT_FSIZE, &small);
        });
        try { file::replace(path, was, longer, journal); } catch (const file::SaveError&) { ::_exit(3); }
        ::_exit(0);
    }
    int status = 0;
    ASSERT_EQ(::waitpid(child, &status, 0), child);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 3) << "the save has to fail";
    EXPECT_EQ(file::read(path), was);
    EXPECT_FALSE(fs::exists(journal));
}

TEST_F(ConfigFileWrite, NoRoomForTheJournalOrNoRightToTheFileChangesNothing) {
    std::ofstream(root / "blocked") << "a file where the state directory should be";
    EXPECT_THROW(file::replace(path, was, longer, root / "blocked" / "journal"), file::SaveError);
    EXPECT_EQ(file::read(path), was);
    if (::geteuid() == 0) GTEST_SKIP() << "root may write any file";
    fs::permissions(path, fs::perms::owner_read);
    EXPECT_THROW(file::replace(path, was, longer, journal), file::SaveError);
    EXPECT_EQ(file::read(path), was);
    EXPECT_FALSE(fs::exists(journal));
}

TEST_F(ConfigFileWrite, AnEditAtTheSameMomentIsNotOverwritten) {
    std::ofstream(path) << "a: 5\n";
    EXPECT_THROW(file::replace(path, was, longer, journal), file::SaveError);
    EXPECT_EQ(file::read(path), "a: 5\n");
}

}
