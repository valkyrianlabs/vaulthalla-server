#include "config/Registry.hpp"

#include "config/File.hpp"
#include "config/config_yaml.hpp"
#include "log/Registry.hpp"

#include <chrono>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <paths.h>

namespace vh::config {

namespace registry_detail {

std::mutex servicePolicyMutex;

// When config.yaml changed last, as far as this server knows: its own saves are no edit by hand.
struct FileSeen {
    std::optional<std::filesystem::file_time_type> written;
    std::chrono::steady_clock::time_point looked;
};
FileSeen& seen() {
    static FileSeen s;
    return s;
}

constexpr auto kLookAgain = std::chrono::seconds(5);

std::optional<std::filesystem::file_time_type> writtenAt() {
    std::error_code ec;
    const auto at = std::filesystem::last_write_time(paths::getConfigPath(), ec);
    return ec ? std::nullopt : std::make_optional(at);
}

// What the daemon has read from (or written to) which file: a value that is different there now was edited by hand.
struct Loaded {
    std::filesystem::path path;
    YAML::Node sections;
};
std::mutex saveMutex;   // taken before servicePolicyMutex, or both at once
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
            using namespace registry_detail;
            if (file::recover(path, journalPath()))
                deprecations_.push_back("the server stopped while a setting was being saved: config.yaml is as it was "
                                        "before, save the setting again");
            seen().written = writtenAt();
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
    std::scoped_lock lock(registry_detail::servicePolicyMutex);
    ensureInitialized();
    return {config_.discovery, config_.pricing};
}

FixesConfig Registry::fixes() {
    std::scoped_lock lock(registry_detail::servicePolicyMutex);
    ensureInitialized();
    return config_.fixes;
}

void Registry::set(const Config& config) {
    std::scoped_lock lock(registry_detail::servicePolicyMutex);
    config_ = config;
    registry_detail::seen().written = registry_detail::writtenAt();
    initialized_ = true;
}

TrashConfig Registry::trash(const bool look) {
    using namespace registry_detail;
    std::scoped_lock lock(saveMutex, servicePolicyMutex);   // never reads a file that is just being saved
    ensureInitialized();
    auto& file = seen();
    const auto now = std::chrono::steady_clock::now();
    if (!look && now - file.looked < kLookAgain) return config_.trash;
    file.looked = now;
    const auto written = writtenAt();
    if (!written || written == file.written) return config_.trash;
    file.written = written;
    try {
        const auto next = loadConfig(paths::getConfigPath()).trash;
        if (next != config_.trash)
            log::Registry::audit()->info("[config] trash in config.yaml was changed by hand: keep {} -> {}, max_size {} -> {}, "
                                         "low_space {} -> {}", keepTimeToString(config_.trash.keep), keepTimeToString(next.keep),
                                         diskShareToString(config_.trash.max_size), diskShareToString(next.max_size),
                                         diskShareToString(config_.trash.low_space), diskShareToString(next.low_space));
        config_.trash = next;
        if (loaded.sections.IsMap()) loaded.sections["trash"] = YAML::convert<TrashConfig>::encode(next);   // read now: save() may change it
    } catch (const std::exception& e) {
        log::Registry::runtime()->warn("[config] config.yaml was changed and can't be read, so the trash keeps its settings: {}",
                                       e.what());
    }
    return config_.trash;
}

void Registry::save(const Config& next) {
    using namespace registry_detail;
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
    // An edit of trash.* by hand while this was saved is still to be found: trash() looks at the file again.
    std::scoped_lock again(servicePolicyMutex);
    seen().written.reset();
}

void Registry::ensureInitialized() {
    if (!initialized_)
        throw std::runtime_error("ConfigRegistry accessed before initialization. Call ConfigRegistry::init() first.");
}

}
