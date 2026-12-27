#pragma once

#include <nlohmann/json_fwd.hpp>
#include <memory>
#include "protocols/ws/Fwd.hpp"

namespace vh::protocols::ws::handler {

using json = nlohmann::json;

// settings.change.*: changing one setting step by step (ops::settings_change). Super admins only.
struct SettingsChange {
    static json get(const json& payload, const std::shared_ptr<Session>& session);
    static json question(const json& payload, const std::shared_ptr<Session>& session);
    static json review(const json& payload, const std::shared_ptr<Session>& session);
    static json save(const json& payload, const std::shared_ptr<Session>& session);
    static json undo(const json& payload, const std::shared_ptr<Session>& session);
};

}
