#pragma once

#include "nlohmann/json_fwd.hpp"
#include "protocols/ws/Fwd.hpp"

#include <memory>

// fs.keep.*, fs.store.set, fs.free and fs.local.*: thin adapters over ops::fs::local.
namespace vh::protocols::ws::handler::fs {

using json = nlohmann::json;

struct Local {
    static json keepSet(const json& payload, const std::shared_ptr<Session>& session);
    static json storeSet(const json& payload, const std::shared_ptr<Session>& session);
    static json keepClear(const json& payload, const std::shared_ptr<Session>& session);
    static json keepShow(const json& payload, const std::shared_ptr<Session>& session);
    static json free(const json& payload, const std::shared_ptr<Session>& session);
    static json status(const json& payload, const std::shared_ptr<Session>& session);
    static json job(const json& payload, const std::shared_ptr<Session>& session);
    static json jobStop(const json& payload, const std::shared_ptr<Session>& session);
};

}
