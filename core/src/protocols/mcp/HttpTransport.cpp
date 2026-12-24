#include "protocols/mcp/HttpTransport.hpp"

#include "protocols/mcp/FileTools.hpp"

#include "auth/stepup/StepUp.hpp"
#include "json/Bounded.hpp"
#include "rbac/identities/User.hpp"
#include "log/AuditOrigin.hpp"
#include "log/Registry.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "version.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <variant>

namespace vh::protocols::mcp {

// Named, not anonymous: the unity build joins this file with others that have helpers of the same names.
namespace http_transport_detail {

namespace bhttp = boost::beast::http;
using Json = nlohmann::json;

std::atomic<int64_t> callDeadlineMs{std::chrono::duration_cast<std::chrono::milliseconds>(kCallDeadline).count()};

const vh::mcp::Catalog& catalog() {
    static const vh::mcp::Catalog value;
    return value;
}

const std::shared_ptr<shell::Router>& shellRouter() {
    static const auto router = [] {
        auto r = std::make_shared<shell::Router>();
        shell::commands::registerAllCommands(r);
        return r;
    }();
    return router;
}

http::model::preview::Response reply(const http::request& req, const bhttp::status status, std::string body,
                                     const std::string_view contentType = "application/json") {
    bhttp::response<bhttp::string_body> res{status, req.version()};
    res.set(bhttp::field::server, "Vaulthalla");
    if (!body.empty()) res.set(bhttp::field::content_type, contentType);
    res.set(bhttp::field::cache_control, "no-store");
    res.keep_alive(req.keep_alive());
    res.body() = std::move(body);
    res.prepare_payload();
    return res;
}

http::model::preview::Response jsonRpcError(const http::request& req, const bhttp::status status, const int code,
                                            const std::string& message) {
    return reply(req, status,
                 Json{{"jsonrpc", "2.0"}, {"id", nullptr}, {"error", {{"code", code}, {"message", message}}}}.dump());
}

std::string_view header(const http::request& req, const bhttp::field f) {
    const auto it = req.find(f);
    return it == req.end() ? std::string_view{} : std::string_view(it->value().data(), it->value().size());
}

std::string_view header(const http::request& req, const std::string_view name) {
    const auto it = req.find(boost::beast::string_view(name.data(), name.size()));
    return it == req.end() ? std::string_view{} : std::string_view(it->value().data(), it->value().size());
}

bool mentions(const std::string_view value, const std::string_view what) {
    return value.find(what) != std::string_view::npos;
}

std::chrono::milliseconds callDeadline() {
    return std::chrono::milliseconds(callDeadlineMs.load(std::memory_order_relaxed));
}

// What `work` returns, run on a thread of its own; nullopt past the call deadline, when it is abandoned, not
// interrupted. `work` owns what it uses (it may outlive the call) and doesn't throw.
template <typename Result>
std::optional<Result> withinDeadline(std::function<Result()> work) {
    struct State {
        std::mutex mutex;
        std::condition_variable cv;
        std::optional<Result> result;
    };
    auto state = std::make_shared<State>();
    std::thread([state, work = std::move(work)] {
        auto result = work();
        const std::scoped_lock lock(state->mutex);
        state->result.emplace(std::move(result));
        state->cv.notify_all();
    }).detach();

    std::unique_lock lock(state->mutex);
    if (!state->cv.wait_for(lock, callDeadline(), [&] { return state->result.has_value(); })) return std::nullopt;
    return std::move(state->result);
}

// One tool call: the CLI line for the principal's user, non-interactive. Abandoned (not interrupted) past the deadline.
vh::mcp::CommandOutput execute(const vh::mcp::Invocation& call, const Principal& principal) {
    if (principal.ended)
        if (auto why = principal.ended()) return {.exit_code = 1, .out = {}, .err = std::move(*why), .confirmation = std::nullopt};
    if (!principal.user || !principal.user->authorizing())
        return {.exit_code = 1, .out = {}, .err = "this account can no longer act", .confirmation = std::nullopt};
    // The catalog refused anything above the ceiling already; the executor holds the line on its own too.
    if (!vh::mcp::withinCeiling(call.effect, principal.ceiling))
        return {.exit_code = 1, .out = {}, .err = vh::mcp::ceilingRefusal("vh " + call.command, call.effect, principal.ceiling),
                .confirmation = std::nullopt};

    auto output = withinDeadline<vh::mcp::CommandOutput>([user = principal.user, origin = principal.origin,
                                                          line = call.line] {
        vh::mcp::CommandOutput out;
        try {
            const log::AuditOrigin scope(origin);
            const shell::AgentCallScope agent;
            const vh::auth::stepup::Scope stepUp(vh::auth::stepup::Channel::Agent);  // #359: agents never step up
            const auto result = shellRouter()->executeLine(line, user, nullptr);
            out.exit_code = result.exit_code;
            out.out = result.stdout_text;
            out.err = result.stderr_text;
            if (result.confirmation)
                out.confirmation = vh::mcp::Confirmation{.code = result.confirmation->code,
                                                         .flags = result.confirmation->flags};
        } catch (const std::exception& e) {
            out = {.exit_code = 1, .out = {}, .err = e.what(), .confirmation = std::nullopt};
        }
        return out;
    });
    if (output) return std::move(*output);
    log::Registry::http()->warn("[mcp] abandoned `{}` after {} ms (it keeps running)", call.command, callDeadline().count());
    return {.exit_code = 1, .out = {},
            .err = "the command did not finish within " + std::to_string(callDeadline().count() / 1000) +
                   " s; it may still complete on the node. Check its effect before retrying.",
            .confirmation = std::nullopt};
}

// One file tool call (vl-mcp's fs_*): checked by prepare within the principal's ceiling, then run as the principal's
// user (files::run) under the same checks, scopes and deadline as a command line.
Json callFileTool(const std::string& name, const Json& arguments, const Principal& principal) {
    const auto options = local_files::options(principal.ceiling);
    auto prepared = vh::mcp::fs::prepare(name, arguments, options);
    if (auto* finished = std::get_if<Json>(&prepared)) return std::move(*finished);
    auto request = std::get<vh::mcp::fs::Request>(std::move(prepared));

    if (principal.ended)
        if (auto why = principal.ended()) return local_files::errorResult(std::move(*why));
    if (!principal.user || !principal.user->authorizing())
        return local_files::errorResult("this account can no longer act");
    // prepare refused anything above the ceiling already; the executor holds the line on its own too.
    if (!vh::mcp::fs::withinCeiling(request.effect, options.ceiling))
        return vh::mcp::fs::ceilingRefused(name, request.effect, options.ceiling);

    auto result = withinDeadline<Json>([user = principal.user, origin = principal.origin, request = std::move(request)] {
        try {
            return files::run(user, request, origin);
        } catch (const std::exception& e) {
            log::Registry::http()->error("[mcp] {} failed: {}", std::string(vh::mcp::fs::toolName(request.tool)),
                                         e.what());
            return local_files::errorResult("the file tool failed on this node");
        }
    });
    if (result) return std::move(*result);
    log::Registry::http()->warn("[mcp] abandoned {} after {} ms (it keeps running)", name, callDeadline().count());
    return local_files::errorResult("the call did not finish within " + std::to_string(callDeadline().count() / 1000) +
                                    " s; it may still complete on the node. Check its effect before retrying.");
}

vh::mcp::FileTools fileTools(const Principal& principal) {
    return {.list = [](const shell::CommandEffect ceiling) { return local_files::definitions(ceiling); },
            .offers = [](const std::string& name) { return local_files::offers(name); },
            .call = [&principal](const std::string& name, const Json& arguments) {
                return callFileTool(name, arguments, principal);
            }};
}

}

void setCallDeadlineForTesting(const std::chrono::milliseconds deadline) {
    http_transport_detail::callDeadlineMs.store(deadline.count(), std::memory_order_relaxed);
}

http::model::preview::Response handle(http::request&& req, const Principal& principal) {
    namespace d = http_transport_detail;
    namespace bhttp = boost::beast::http;
    using Json = nlohmann::json;

    // DNS rebinding and cross-site requests are refused regardless of how the principal authenticated (MCP: validate
    // Origin).
    if (!d::header(req, bhttp::field::origin).empty())
        return d::reply(req, bhttp::status::forbidden, Json{{"error", "Origin not allowed"}}.dump());

    if (req.method() != bhttp::verb::post) {
        // No server-initiated stream (GET) and no MCP session to end (DELETE).
        auto res = d::reply(req, bhttp::status::method_not_allowed, {});
        std::visit([](auto& r) { r.set(bhttp::field::allow, "POST"); }, res);
        return res;
    }

    if (const auto version = d::header(req, "MCP-Protocol-Version"); !version.empty()) {
        const auto& supported = vh::mcp::kProtocolVersions;
        if (std::ranges::find(supported, version) == supported.end())
            return d::jsonRpcError(req, bhttp::status::bad_request, -32600,
                                   "Unsupported MCP-Protocol-Version: " + std::string(version));
    }
    if (!d::mentions(d::header(req, bhttp::field::content_type), "application/json"))
        return d::jsonRpcError(req, bhttp::status::unsupported_media_type, -32600, "Content-Type must be application/json");
    if (const auto accept = d::header(req, bhttp::field::accept);
        !accept.empty() && !d::mentions(accept, "application/json") && !d::mentions(accept, "*/*"))
        return d::jsonRpcError(req, bhttp::status::not_acceptable, -32600, "Accept must allow application/json");

    const auto message = vh::bounded_json::tryParse(req.body());
    if (message.is_discarded())
        return d::reply(req, bhttp::status::bad_request, vh::mcp::Server::parseError().dump());
    if (message.is_array())
        return d::jsonRpcError(req, bhttp::status::bad_request, -32600, "Batches are not supported: send one message");

    vh::mcp::Server server(d::catalog(), [&principal](const vh::mcp::Invocation& call) { return d::execute(call, principal); },
                           VH_VERSION, principal.ceiling, d::fileTools(principal));
    if (principal.refused) server.onCeilingRefusal(principal.refused);
    const auto answer = server.handle(message);
    if (!answer) return d::reply(req, bhttp::status::accepted, {});  // a notification or a response: nothing to say
    return d::reply(req, bhttp::status::ok, answer->dump(-1, ' ', false, Json::error_handler_t::replace));
}

}
