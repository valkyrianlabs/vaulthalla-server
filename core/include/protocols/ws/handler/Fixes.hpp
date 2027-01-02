#pragma once

#include <nlohmann/json_fwd.hpp>

#include <memory>

namespace vh::protocols::ws { class Session; }

namespace vh::protocols::ws::handler {

// diag.rules.list and diag.fix.apply: ops::fixes.
struct Fixes {
    static nlohmann::json rulesList(const nlohmann::json& payload, const std::shared_ptr<Session>& session);
    static nlohmann::json apply(const nlohmann::json& payload, const std::shared_ptr<Session>& session);
};

}
