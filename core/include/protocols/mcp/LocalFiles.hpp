#pragma once

// The file tools AI apps get over MCP (fs_list ... fs_delete, from the vl-mcp library, subprojects/vl-mcp.wrap) as both
// transports list them, and how the local `vh mcp` hands a call to the daemon. Header-only, shared by the vh client
// (core/main/cli_mcp.cpp) and the daemon (protocols/mcp/FileTools.cpp, protocols/shell/Server.cpp), which execute it.
//
// The local `vh mcp` checks a call with vl-mcp's prepare (no ceiling: the local client is the terminal's user) and
// answers a refused one itself; a valid one goes to the daemon as one control-socket request of its own, which the
// daemon checks again (the client is not trusted to have checked) and executes as the peer-UID account:
//
//   request  {"cmd": "mcp-fs", "interactive": false, "agent": true,
//             "mcp_fs": {"v": 1, "tool": "fs_write", "arguments": {...}}}
//   reply    {"type": "result", "ok": <not isError>, "exit_code": 0, "mcp": <the CallToolResult>}
//
// The arguments travel as validated, except fs_write's data, which always travels as base64: text sent as JSON could
// grow six times (a control character is "\u0001"), base64 by a third. So the largest write prepare accepts fits the
// socket's 1 MiB request frame (static_assert below).

#include "mcp/fs/Contract.hpp"
#include "mcp/fs/Tools.hpp"
#include "protocols/shell/Transfer.hpp"
#include "types.hpp"  // protocols::shell::CommandEffect (core/usage)

#include <nlohmann/json.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace vh::protocols::mcp::local_files {

using Json = nlohmann::json;

inline constexpr int kVersion = 1;
inline constexpr std::string_view kCommand = "mcp-fs";
inline constexpr std::string_view kKey = "mcp_fs";

// The control socket's request frame (protocols/shell/SocketIO.hpp: SocketIO::kMaxFrameBytes).
inline constexpr std::size_t kMaxRequestFrameBytes = std::size_t{1} << 20;

// vl-mcp's Effect has the values of the server's CommandEffect (README, "Using it").
static_assert(static_cast<int>(vh::mcp::fs::Effect::Unset) == static_cast<int>(shell::CommandEffect::Unset));
static_assert(static_cast<int>(vh::mcp::fs::Effect::Read) == static_cast<int>(shell::CommandEffect::Read));
static_assert(static_cast<int>(vh::mcp::fs::Effect::Write) == static_cast<int>(shell::CommandEffect::Write));
static_assert(static_cast<int>(vh::mcp::fs::Effect::Destructive) ==
              static_cast<int>(shell::CommandEffect::Destructive));

[[nodiscard]] constexpr vh::mcp::fs::Effect effectOf(const shell::CommandEffect effect) noexcept {
    return static_cast<vh::mcp::fs::Effect>(static_cast<int>(effect));
}

// The library's limits, which both transports use: the definitions state them, and the frame bound below holds for
// them. The largest forwarded request: fs_write's data as base64, and every other string at its limit, JSON-escaped
// at six bytes a byte, with room for the keys.
inline constexpr vh::mcp::fs::Limits kLimits{};
inline constexpr std::size_t kLargestForwardedRequest =
    4 * ((kLimits.write_max + 2) / 3) +
    6 * (vh::mcp::fs::kMaxPathBytes + vh::mcp::fs::kMaxVaultBytes + vh::mcp::fs::kMaxVersionBytes) + 4096;
static_assert(kLargestForwardedRequest < kMaxRequestFrameBytes,
              "the largest fs_write vl-mcp accepts must fit the control socket's request frame");

// The tools/list definitions within `ceiling` (computed once per ceiling).
[[nodiscard]] inline const Json& definitions(const shell::CommandEffect ceiling) {
    static const std::array<Json, 4> byCeiling{
        vh::mcp::fs::tools({.ceiling = vh::mcp::fs::Effect::Unset, .limits = kLimits}),
        vh::mcp::fs::tools({.ceiling = vh::mcp::fs::Effect::Read, .limits = kLimits}),
        vh::mcp::fs::tools({.ceiling = vh::mcp::fs::Effect::Write, .limits = kLimits}),
        vh::mcp::fs::tools({.ceiling = vh::mcp::fs::Effect::Destructive, .limits = kLimits}),
    };
    const auto i = static_cast<std::size_t>(effectOf(ceiling));
    return byCeiling.at(i < byCeiling.size() ? i : 0);
}

[[nodiscard]] inline bool offers(const std::string& name) { return vh::mcp::fs::parseTool(name).has_value(); }

[[nodiscard]] inline vh::mcp::fs::Options options(const shell::CommandEffect ceiling) {
    return {.ceiling = effectOf(ceiling), .limits = kLimits};
}

// The arguments as the client forwards them: as the agent sent them (prepare accepted them, so they hold no unknown
// field), fs_write's data replaced by its bytes in base64.
[[nodiscard]] inline Json forwarded(const vh::mcp::fs::Request& request, Json arguments) {
    if (arguments.is_null()) arguments = Json::object();
    if (request.tool == vh::mcp::fs::Tool::Write) {
        const auto* bytes = reinterpret_cast<const std::uint8_t*>(request.data.data());
        arguments["data"] = shell::transfer::encode(std::span<const std::uint8_t>(bytes, request.data.size()));
        arguments["encoding"] = "base64";
    }
    return arguments;
}

// The control-socket request for one call.
[[nodiscard]] inline Json request(const std::string& tool, Json arguments) {
    // No command line: a daemon without file tools refuses the request ("invalid request") instead of running one.
    return {{"cmd", kCommand},
            {"interactive", false},
            {"agent", true},
            {kKey, {{"v", kVersion}, {"tool", tool}, {"arguments", std::move(arguments)}}}};
}

// A plain error result (a transport's own failure: the daemon unreachable, a session that ended, a deadline).
[[nodiscard]] inline Json errorResult(std::string text) {
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
    return {{"content", Json::array({{{"type", "text"}, {"text", std::move(text)}}})}, {"isError", true}};
}

}
