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
    // fixes.* as it is now. For any thread.
    static FixesConfig fixes();
    // In memory only. A setting somebody changed goes through save().
    static void set(const Config& config);
    // trash.* as it is now. An edit of config.yaml by hand counts within seconds (`look`: at once), without a restart; one
    // that doesn't parse changes nothing, and is logged once. For any thread.
    static TrashConfig trash(bool look = false);
    // Writes what differs from the current configuration into config.yaml, as it is on disk now, and makes `next`
    // current. Everything else in the file stays byte for byte (config/File.hpp). Throws file::SaveError, with the
    // file and the configuration unchanged, when it can't be written or when one of the values was edited in the file
    // since the daemon read it.
    static void save(const Config& next);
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
