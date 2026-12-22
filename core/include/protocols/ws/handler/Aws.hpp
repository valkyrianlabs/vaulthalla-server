#pragma once

#include "protocols/ws/Fwd.hpp"

#include <nlohmann/json_fwd.hpp>

#include <memory>

namespace vh::protocols::ws::handler {

// aws.setup: preparing IAM Roles Anywhere (ops::aws_authority). The authority itself is `vh aws authority` on the server.
struct Aws {
    static nlohmann::json setup(const nlohmann::json& payload, const std::shared_ptr<Session>& session);
};

}
