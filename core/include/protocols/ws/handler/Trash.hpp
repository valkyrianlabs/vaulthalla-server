#pragma once

#include "protocols/ws/Fwd.hpp"

#include <nlohmann/json_fwd.hpp>

#include <memory>

namespace vh::protocols::ws::handler {

using json = nlohmann::json;

// trash.*: thin adapters over ops::trash.
struct Trash {
    static json list(const json& payload, const std::shared_ptr<Session>& session);
    static json restore(const json& payload, const std::shared_ptr<Session>& session);
    static json empty(const json& payload, const std::shared_ptr<Session>& session);
    static json keepGet(const json& payload, const std::shared_ptr<Session>& session);
    static json keepSet(const json& payload, const std::shared_ptr<Session>& session);
    static json check(const json& payload, const std::shared_ptr<Session>& session);
    static json serverGet(const std::shared_ptr<Session>& session);
    static json serverSet(const json& payload, const std::shared_ptr<Session>& session);
};

}
