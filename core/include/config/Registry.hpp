#pragma once

#include "config/Config.hpp"

#include <mutex>
#include <string>
#include <vector>

namespace vh::config {

// A single read of the discovery limits and pricing policy for peer I/O threads.
struct ServicePolicy {
    DiscoveryConfig discovery;
    PricingConfig pricing;
};

class Registry {
public:
    static void init();
    static const Config& get();
    static ServicePolicy servicePolicy();
    static void set(const Config& config);
    // Deprecated config.yaml keys seen by init() (see loadConfig); the daemon logs them once logging is up.
    static const std::vector<std::string>& deprecations();

private:
    static void ensureInitialized();

    static inline Config config_;
    static inline std::vector<std::string> deprecations_;
    static inline bool initialized_ = false;
    static inline std::once_flag init_flag_;
};

} // namespace vh::config
