#pragma once

#include "lockbox/Fwd.hpp"
#include "protocols/ws/Fwd.hpp"

#include <functional>
#include <memory>
#include <nlohmann/json_fwd.hpp>

// Lockbox management commands (design/core/lockbox.md "Commands"): lockbox.create, .list, .get, .collect, .purge,
// .revoke and .delete. Thin: each names the caller from the session, calls lockbox::Manager and shapes its answer.
// The router lets only signed-in console sessions and (unscoped, direct) device sessions reach them; the handlers
// refuse every other session too (fail closed, ops::Denied).
namespace vh::protocols::ws::handler::lockbox {

using json = nlohmann::json;

struct Lockboxes {
    using ManagerFactory = std::function<std::shared_ptr<vh::lockbox::Manager>()>;

    static json create(const json& payload, const std::shared_ptr<Session>& session);
    static json list(const json& payload, const std::shared_ptr<Session>& session);
    static json get(const json& payload, const std::shared_ptr<Session>& session);
    static json collect(const json& payload, const std::shared_ptr<Session>& session);
    static json purge(const json& payload, const std::shared_ptr<Session>& session);
    static json revoke(const json& payload, const std::shared_ptr<Session>& session);
    static json remove(const json& payload, const std::shared_ptr<Session>& session);

    // Who is asking: the session's user, and its devices row on a device session. ops::Denied for any session that is
    // not a signed-in console session or a paired, unscoped, direct device session.
    [[nodiscard]] static vh::lockbox::Caller callerOf(const std::shared_ptr<Session>& session);

    // The Lockbox model (core/usage contract): the row as Manager hands it out. `template` only when the row carries
    // it (get, create, collect, purge, revoke), `opener_wrap` only when Manager kept it (the owner).
    [[nodiscard]] static json lockboxJson(const vh::lockbox::Lockbox& lockbox);

    // The Manager every lockbox handler (management and public) uses; the daemon's by default.
    [[nodiscard]] static std::shared_ptr<vh::lockbox::Manager> manager();
    static void setManagerFactoryForTesting(ManagerFactory factory);
    static void resetManagerFactoryForTesting();
};

}
