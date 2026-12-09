#pragma once

#include <memory>
#include <nlohmann/json_fwd.hpp>
#include "protocols/ws/Fwd.hpp"

// vault.opaque.* (ops::opaque_vaults, #553; .claude/context/opaque-vaults.md): the read-outs of the opaque vaults this
// server hosts, for its super admins. No dump here: the archive leaves only through `vh vault opaque dump`.
namespace vh::protocols::ws::handler {

using json = nlohmann::json;

struct OpaqueVaults {
    static json list(const std::shared_ptr<Session>& session);
    static json get(const json& payload, const std::shared_ptr<Session>& session);
};

}
