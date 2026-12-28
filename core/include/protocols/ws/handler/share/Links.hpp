#pragma once

#include <functional>
#include <memory>
#include <nlohmann/json_fwd.hpp>
#include "protocols/ws/Fwd.hpp"
#include "share/Fwd.hpp"

namespace vh::share::packages {
struct Front;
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

    // A link as its managers see it: the management JSON without token material (ShareLink). `via`: the linked server it
    // opens at, and whether its maker may not send files that way any more. `transfers`: what became of its downloads.
    static json managementJson(const vh::share::Link& link, const vh::share::transfers::Summary& transfers,
                               const vh::share::packages::Front* via = nullptr, bool viaDenied = false);

    static void setManagerFactoryForTesting(ManagerFactory factory);
    static void resetManagerFactoryForTesting();
};

}
