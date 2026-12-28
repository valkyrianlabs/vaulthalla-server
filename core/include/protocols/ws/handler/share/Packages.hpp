#pragma once

#include "protocols/ws/Fwd.hpp"
#include "share/Fwd.hpp"
#include "share/Packages.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json_fwd.hpp>

namespace vh::share::transfers {
struct Summary;
}

namespace vh::protocols::ws::handler::share {

using json = nlohmann::json;

// Packages (design/sharing/packages.md): what the people who send them do in the console (package.*).
struct Packages {
    static json options(const json& payload, const std::shared_ptr<Session>& session);
    static json list(const json& payload, const std::shared_ptr<Session>& session);
    static json get(const json& payload, const std::shared_ptr<Session>& session);
    static json create(const json& payload, const std::shared_ptr<Session>& session);
    static json update(const json& payload, const std::shared_ptr<Session>& session);
    static json pause(const json& payload, const std::shared_ptr<Session>& session);
    static json resume(const json& payload, const std::shared_ptr<Session>& session);
    static json end(const json& payload, const std::shared_ptr<Session>& session);
    static json remove(const json& payload, const std::shared_ptr<Session>& session);
    static json link(const json& payload, const std::shared_ptr<Session>& session);
    static json replaceLink(const json& payload, const std::shared_ptr<Session>& session);

    // The contract's Package. Who only manages the vault's sharing sees whose it is and how it is used, not what is in it.
    static json packageJson(const vh::share::packages::Overview& overview, const vh::share::transfers::Summary& transfers);
};

// What the page of the person who gets one asks (package.public.*). Every request carries the tokens it needs, and none
// changes the socket's session: the same answers serve a visitor of this server and one a linked server speaks for.
struct PackageVisitor {
    struct Client {
        std::optional<std::string> address, userAgent;
        std::optional<std::string> front{};  // the linked server they came to, by node id; none: this one
        bool shareLink{false};               // what they came with: a share link that is just a download, not a package's
    };

    // `command` is one of Router::isPackageVisitorCommand's.
    static json answer(std::string_view command, const json& payload, const Client& client);

    static json open(const json& payload, const std::shared_ptr<Session>& session);
    static json sendCode(const json& payload, const std::shared_ptr<Session>& session);
    static json confirmCode(const json& payload, const std::shared_ptr<Session>& session);

    // The contract's PackageForRecipient; `downloadToken` is what its download is asked for with.
    static json packageJson(const vh::share::packages::Visit& visit, const std::string& downloadToken);

    using ManagerFactory = std::function<std::shared_ptr<vh::share::Manager>()>;
    static void setManagerFactoryForTesting(ManagerFactory factory);
    static void resetManagerFactoryForTesting();
};

}
