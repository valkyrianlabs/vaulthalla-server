#pragma once

#include <functional>
#include <memory>
#include <nlohmann/json_fwd.hpp>
#include "protocols/ws/Fwd.hpp"
#include "share/Fwd.hpp"

namespace vh::share::through {
struct Standing;
}
namespace vh::share::transfers {
struct Summary;
}

namespace vh::protocols::ws::handler::share {

using json = nlohmann::json;

struct Links {
    using ManagerFactory = std::function<std::shared_ptr<vh::share::Manager>()>;

    static json create(const json& payload, const std::shared_ptr<Session>& session);
    static json get(const json& payload, const std::shared_ptr<Session>& session);
    static json list(const json& payload, const std::shared_ptr<Session>& session);
    static json update(const json& payload, const std::shared_ptr<Session>& session);
    static json revoke(const json& payload, const std::shared_ptr<Session>& session);
    static json rotateToken(const json& payload, const std::shared_ptr<Session>& session);
    // share.through.options: the "Share through" menu (share/Through.hpp).
    static json throughOptions(const json& payload, const std::shared_ptr<Session>& session);

    // A link as its managers see it: the management JSON without token material (ShareLink). `transfers`: what became of its
    // downloads. `through`: where it opens.
    static json managementJson(const vh::share::Link& link, const vh::share::transfers::Summary& transfers,
                               const vh::share::through::Standing& through);

    static void setManagerFactoryForTesting(ManagerFactory factory);
    static void resetManagerFactoryForTesting();
};

}
