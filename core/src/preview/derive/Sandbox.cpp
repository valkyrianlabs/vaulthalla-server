#include "preview/derive/Sandbox.hpp"

#include "config/Registry.hpp"

namespace vh::preview::derive {

Limits limitsFromConfig() {
    const auto& derive = config::Registry::get().preview.derive;
    Limits limits;
    limits.maxAddressSpaceBytes = derive.max_ram_bytes;
    limits.maxCpuSeconds = derive.max_cpu_seconds;
    limits.wallTimeout = std::chrono::seconds(derive.wall_timeout_seconds);
    limits.maxOutputBytes = derive.max_output_bytes;
    return limits;
}

}
