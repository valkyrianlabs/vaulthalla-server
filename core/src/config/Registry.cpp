#include "config/Registry.hpp"

#include "config/File.hpp"
#include "config/config_yaml.hpp"

#include <filesystem>
#include <stdexcept>
#include <paths.h>

namespace vh::config {

namespace {
std::mutex servicePolicyMutex;

// What the daemon has read from (or written to) which file: a value that is different there now was edited by hand.
struct Loaded {
    std::filesystem::path path;
    YAML::Node sections;
};
std::mutex saveMutex;
Loaded loaded;

void remember(const std::filesystem::path& path, const YAML::Node& sections) {
    loaded.path = path;
    loaded.sections.reset(YAML::Clone(sections));
}

std::filesystem::path journalPath() { return paths::getBackingPath() / ".config-save"; }

}

void Registry::init() {
    std::call_once(init_flag_, [&]() {
        const auto path = paths::getConfigPath();
        try {
            if (file::recover(path, journalPath()))
                deprecations_.push_back("the server stopped while a setting was being saved: config.yaml is as it was "
                                        "before, save the setting again");
            config_ = loadConfig(path, &deprecations_);
            remember(path, writableSections(config_));
        } catch (const std::exception& e) {
            throw std::runtime_error("cannot load config " + std::string(path) + ": " + e.what());
        }
        initialized_ = true;
    });
}

const Config& Registry::get() {
    ensureInitialized();
    return config_;
}

const std::vector<std::string>& Registry::deprecations() { return deprecations_; }

ServicePolicy Registry::servicePolicy() {
    std::scoped_lock lock(servicePolicyMutex);
    ensureInitialized();
    return {config_.discovery, config_.pricing};
}

void Registry::set(const Config& config) {
    std::scoped_lock lock(servicePolicyMutex);
    config_ = config;
    initialized_ = true;
}

void Registry::save(const Config& next) {
    std::scoped_lock lock(saveMutex);
    ensureInitialized();
    const auto path = paths::getConfigPath();
    const bool exists = std::filesystem::exists(path);
    const auto templatePath = path.parent_path() / "config_template.yaml.in";
    const auto text = exists ? file::read(path) : std::filesystem::exists(templatePath) ? file::read(templatePath) : "";

    YAML::Node onDisk;
    try {
        onDisk.reset(writableSections(configFromText(text)));
    } catch (const std::exception& e) {
        throw file::SaveError("The setting was not saved: config.yaml has an error, repair it first (" +
                              std::string(e.what()) + ").");
    }
    if (!exists || loaded.path != path) remember(path, onDisk);

    std::vector<file::Change> wanted;
    // A file that is gone is written again whole: everything the template doesn't already say.
    for (auto& change : file::changes(exists ? writableSections(config_) : onDisk, writableSections(next))) {
        const auto now = file::at(onDisk, change.path);
        if (file::same(now, change.value)) {
            file::put(loaded.sections, change);   // what the file says is what the daemon uses from now on
            continue;
        }
        if (!file::same(now, file::at(loaded.sections, change.path)))
            throw file::SaveError("The setting was not saved: " + change.name() + " was changed in config.yaml after "
                                  "the server read the file. Restart the server to use the file's value, then change "
                                  "the setting again.");
        wanted.push_back(std::move(change));
    }

    if (!wanted.empty()) {
        const auto edited = file::apply(text, wanted);
        try {
            (void)configFromText(edited);
        } catch (const std::exception& e) {
            throw file::SaveError("The setting was not saved: the server could not start with it (" +
                                  std::string(e.what()) + ").");
        }
        if (exists) file::replace(path, text, edited, journalPath());
        else file::create(path, edited);
        for (const auto& change : wanted) file::put(loaded.sections, change);
    }
    set(next);
}

void Registry::ensureInitialized() {
    if (!initialized_)
        throw std::runtime_error("ConfigRegistry accessed before initialization. Call ConfigRegistry::init() first.");
}

}
