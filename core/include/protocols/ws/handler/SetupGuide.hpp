#pragma once

#include <nlohmann/json_fwd.hpp>
#include <memory>
#include "protocols/ws/Fwd.hpp"

namespace vh::protocols::ws::handler {

using json = nlohmann::json;

// setup.guide.*: the first-time setup guide (ops::setup_guide). Super admins only.
struct SetupGuide {
    static json get(const json& payload, const std::shared_ptr<Session>& session);
    static json state(const std::shared_ptr<Session>& session);
    static json answer(const json& payload, const std::shared_ptr<Session>& session);
    static json recommended(const json& payload, const std::shared_ptr<Session>& session);
    static json update(const json& payload, const std::shared_ptr<Session>& session);
};

}
