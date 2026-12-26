#pragma once

#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>
#include <yaml-cpp/yaml.h>

// config.yaml as the operator's own text. A saved setting changes that value and nothing else: comments, order, blank
// lines, unknown keys and commented-out examples stay byte for byte. The file is never left half written.
namespace vh::config::file {

// The setting was not saved and the file is as it was. The text is for the person who saved it.
struct SaveError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct Change {
    std::vector<std::string> path;     // {"auth", "mfa", "policy"}
    std::optional<YAML::Node> value;   // nullopt: the key goes away

    [[nodiscard]] std::string name() const;   // auth.mfa.policy
};

// What turns `from` into `to`: maps key by key, a scalar or a list as a whole.
std::vector<Change> changes(const YAML::Node& from, const YAML::Node& to);
// The value at `path`, nullopt when there is none.
std::optional<YAML::Node> at(const YAML::Node& root, const std::vector<std::string>& path);
// Makes one change in a tree.
void put(YAML::Node& root, const Change& change);
// Same type and content; how either is written (quotes, flow or block) doesn't count.
bool same(const std::optional<YAML::Node>& a, const std::optional<YAML::Node>& b);

// `text` with the changes made in place. Checks its own result: whatever the file looks like, either exactly these
// values changed or it throws SaveError.
std::string apply(const std::string& text, const std::vector<Change>& changes);

std::string read(const std::filesystem::path& file);

// Writes `now` over a file holding `was`. The daemon may write config.yaml but not create files beside it
// (/etc/vaulthalla is root's), so a temporary file and a rename are not available: both texts go into `journal` first
// (in the daemon's own state directory), then the file is written in place, which also keeps its owner, mode, ACLs and
// symlink. A write that fails is undone at once, one that is cut off by a crash is undone by recover().
void replace(const std::filesystem::path& file, const std::string& was, const std::string& now,
             const std::filesystem::path& journal);

// A config.yaml that doesn't exist yet: written aside and renamed, 0640.
void create(const std::filesystem::path& file, const std::string& text);

// Before config.yaml is read at startup: puts the old text back if a save was cut off. A file somebody has repaired or
// edited since is left alone. True if the old text was put back.
bool recover(const std::filesystem::path& file, const std::filesystem::path& journal);

// Called before each step of replace()'s write to the file (1..3). Tests end the process there.
void setWriteHookForTesting(void (*hook)(int step));

}
