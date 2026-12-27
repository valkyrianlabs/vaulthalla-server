// The daemon's built-in defaults are the shipped config.yaml's values. They had drifted apart: a server whose file
// lacked a line, or came from an older version, behaved differently from a new one, and nothing said so.

#include "config/Config.hpp"
#include "config/File.hpp"
#include "config/config_yaml.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <functional>
#include <string>
#include <tuple>
#include <vector>

namespace vh::test_config_defaults {

namespace file = config::file;
using config::Config;
using json = nlohmann::json;
using Path = std::vector<std::string>;

std::string shippedText() {
    return file::read(std::filesystem::path(VH_TEST_ASSETS_DIR).parent_path().parent_path() / "deploy" / "config" / "config.yaml");
}

// The sections the daemon never writes back, so writableSections() leaves them out.
auto operatorsOwn(const Config& c) {
    return std::tuple(c.mount.mode, c.secrets.require_hardware, c.secrets.allow_development_file_backend,
                      c.secrets.tpm_pcr_policy, c.cloud.endpoint, c.cloud.storage_poll_minutes,
                      c.cloud.storage_default_retention_days, c.cloud.storage_ended_grace_hours);
}

std::string text(const std::optional<YAML::Node>& node) { return node ? YAML::Dump(*node) : "(nothing)"; }

void expectShipped(const Config& got, const Config& shipped) {
    const auto want = config::writableSections(shipped);
    for (const auto& change : file::changes(want, config::writableSections(got)))
        ADD_FAILURE() << change.name() << " is " << text(change.value) << " in the code and "
                      << text(file::at(want, change.path)) << " in the shipped file (or, where that has no line, in config::Config): make them the same";
    EXPECT_EQ(operatorsOwn(got), operatorsOwn(shipped));
}

TEST(ConfigDefaults, WithoutAFileTheDaemonRunsWithTheShippedValues) {
    const auto shipped = config::configFromText(shippedText());
    expectShipped(Config{}, shipped);
    expectShipped(config::configFromText("{}"), shipped);
}

// Every key, group and section taken out on its own: nothing changes, and the daemon still starts. Once for the shipped
// file, once for a file that spells out everything the daemon knows (the shipped one leaves out email, preview and more).
TEST(ConfigDefaults, AMissingLineMeansTheShippedValue) {
    const auto shipped = config::configFromText(shippedText());
    int tried = 0;
    for (const auto& raw : {YAML::Load(shippedText()), config::writableSections(shipped)}) {
        const std::function<void(const YAML::Node&, const Path&)> each = [&](const YAML::Node& node, const Path& path) {
            if (!path.empty()) {
                const file::Change without{path, std::nullopt};
                SCOPED_TRACE("without " + without.name());
                auto tree = YAML::Clone(raw);
                file::put(tree, without);
                EXPECT_NO_THROW(expectShipped(config::configFromText(YAML::Dump(tree)), shipped));
                ++tried;
            }
            if (!node.IsMap()) return;
            for (const auto& entry : node) {
                auto next = path;
                next.push_back(entry.first.Scalar());
                each(entry.second, next);
            }
        };
        each(raw, {});
    }
    EXPECT_GT(tried, 350);
}

// settings.update: a member the client removed (null in a merge patch) gets the same default, or stays as it is.
TEST(ConfigDefaults, AMissingMemberOfTheSettingsDocumentMeansTheShippedValue) {
    const auto shipped = config::configFromText(shippedText());
    const json whole(shipped);
    int tried = 0;
    const std::function<void(const json&, const json::json_pointer&)> each = [&](const json& node, const json::json_pointer& at) {
        for (const auto& [key, value] : node.items()) {
            const auto here = at / key;
            if (value.is_object()) {
                each(value, here);
                continue;
            }
            SCOPED_TRACE("without " + here.to_string());
            auto document = whole;
            document[at].erase(key);
            auto got = shipped;
            EXPECT_NO_THROW(document.get_to(got));
            expectShipped(got, shipped);
            ++tried;
        }
    };
    each(whole, json::json_pointer());
    EXPECT_GT(tried, 100);
}

}
