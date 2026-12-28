#pragma once

#include "protocols/ws/Fwd.hpp"

#include <nlohmann/json_fwd.hpp>

#include <memory>

namespace vh::protocols::ws::handler {

using json = nlohmann::json;

// sync.outside.*: thin adapters over ops::outside (.claude/context/outside-changes.md).
struct OutsideChanges {
    static json list(const json& payload, const std::shared_ptr<Session>& session);
    static json files(const json& payload, const std::shared_ptr<Session>& session);
    static json decide(const json& payload, const std::shared_ptr<Session>& session);
    static json hold(const json& payload, const std::shared_ptr<Session>& session);
};

}
