#pragma once

#include "protocols/ws/Fwd.hpp"

#include <memory>
#include <nlohmann/json_fwd.hpp>

namespace vh::protocols::ws::handler {

using json = nlohmann::json;

// sync.progress.* and sync.parity.* (design/sync/progress.md): what the sync passes are doing, pushed while subscribed
// (protocols::ws::SyncNotifier), and what each bucket holds, through ops::sync_status.
struct SyncProgress {
    static json get(const json& payload, const std::shared_ptr<Session>& session);
    static json subscribe(const json& payload, const std::shared_ptr<Session>& session);
    static json unsubscribe(const json& payload, const std::shared_ptr<Session>& session);
    static json hybridReview(const json& payload, const std::shared_ptr<Session>& session);
    static json hybridConvert(const json& payload, const std::shared_ptr<Session>& session);
    static json mirrorReview(const json& payload, const std::shared_ptr<Session>& session);
    static json mirrorConfirm(const json& payload, const std::shared_ptr<Session>& session);
    static json parity(const json& payload, const std::shared_ptr<Session>& session);
    static json missing(const json& payload, const std::shared_ptr<Session>& session);
};

}
