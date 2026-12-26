#include "config/Registry.hpp"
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

}

void Registry::init() {
    std::call_once(init_flag_, [&]() {
        const auto path = paths::getConfigPath();
        try {
            registry_detail::seen().written = registry_detail::writtenAt();
            config_ = loadConfig(path, &deprecations_);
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

void Registry::set(const Config& config) {
    std::scoped_lock lock(registry_detail::servicePolicyMutex);
    config_ = config;
    registry_detail::seen().written = registry_detail::writtenAt();   // (saved just before)
    initialized_ = true;
}

TrashConfig Registry::trash(const bool look) {
    using namespace registry_detail;
    std::scoped_lock lock(servicePolicyMutex);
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
    } catch (const std::exception& e) {
        log::Registry::runtime()->warn("[config] config.yaml was changed and can't be read, so the trash keeps its settings: {}",
                                       e.what());
    }
    return config_.trash;
}

void Registry::ensureInitialized() {
    if (!initialized_)
        throw std::runtime_error("ConfigRegistry accessed before initialization. Call ConfigRegistry::init() first.");
}

}
