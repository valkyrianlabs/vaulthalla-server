#pragma once

#include "protocols/ws/Fwd.hpp"

#include <memory>
#include <nlohmann/json_fwd.hpp>

// The lockbox page's two commands (design/core/lockbox.md "Commands"), on a /ws/lockbox (LockboxPublic) session only:
// lockbox.public.open {token} and lockbox.public.submit {token, envelope}. Rate limited per client address and token
// lookup id (ShareRateLimit); the submitter's address recorded is Session::clientAddress, never the proxy peer.
namespace vh::protocols::ws::handler::lockbox {

using json = nlohmann::json;

struct Public {
    static json open(const json& payload, const std::shared_ptr<Session>& session);
    static json submit(const json& payload, const std::shared_ptr<Session>& session);
};

}
