// The file tools AI apps get over MCP (vl-mcp's fs_*), as both transports serve them, without a database: the
// definitions each ceiling lists on the remote /mcp and the local `vh mcp`, a call above the ceiling refused (and
// reported) before anything runs, the local request's frame holding the largest write vl-mcp takes, and the daemon
// checking a local call again instead of trusting the client. Execution is test_mcp_file_tools_db.

#include "Mcp.hpp"
#include "protocols/http/Router.hpp"
#include "protocols/mcp/FileTools.hpp"
#include "protocols/mcp/HttpTransport.hpp"
#include "protocols/mcp/LocalFiles.hpp"
#include "protocols/shell/SocketIO.hpp"

#include "mcp/fs/Tools.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <sys/socket.h>
#include <unistd.h>

#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

namespace vh::test_mcp_file_tools {

using json = nlohmann::json;
using protocols::shell::CommandEffect;
namespace local = protocols::mcp::local_files;
namespace bhttp = boost::beast::http;

std::set<std::string> names(const json& tools) {
    std::set<std::string> out;
    for (const auto& t : tools) out.insert(t.at("name").get<std::string>());
    return out;
}

const std::set<std::string> kRead{"fs_list", "fs_read"};
const std::set<std::string> kWrite{"fs_list", "fs_read", "fs_write", "fs_mkdir", "fs_copy", "fs_rename"};
const std::set<std::string> kAll{"fs_list", "fs_read", "fs_write", "fs_mkdir", "fs_copy", "fs_rename", "fs_delete"};

// The remote /mcp as a device's principal reaches it (no user: nothing here may get as far as running).
struct Remote {
    protocols::mcp::Principal principal;
    std::vector<std::pair<std::string, std::string>> refused;

    explicit Remote(const CommandEffect ceiling) {
        principal.ceiling = ceiling;
        principal.origin = "device test mcp";
        principal.refused = [this](const std::string& command, const std::string& effect) {
            refused.emplace_back(command, effect);
        };
    }

    json post(const json& message) {
        protocols::http::request req{bhttp::verb::post, "/mcp", 11};
        req.set(bhttp::field::content_type, "application/json");
        req.body() = message.dump();
        req.prepare_payload();
        const auto res = protocols::mcp::handle(std::move(req), principal);
        const auto* text = std::get_if<bhttp::response<bhttp::string_body>>(&res);
        if (!text) return nullptr;
        return json::parse(text->body());
    }

    json list() { return post({{"jsonrpc", "2.0"}, {"id", 1}, {"method", "tools/list"}}).at("result").at("tools"); }

    json call(const std::string& name, const json& arguments) {
        return post({{"jsonrpc", "2.0"}, {"id", 2}, {"method", "tools/call"},
                     {"params", {{"name", name}, {"arguments", arguments}}}})
            .at("result");
    }
};

std::set<std::string> fileToolsIn(const json& tools) {
    std::set<std::string> out;
    for (const auto& n : names(tools))
        if (vh::mcp::fs::parseTool(n)) out.insert(n);
    return out;
}

TEST(McpFileTools, EachCeilingListsItsToolsOnBothTransports) {
    EXPECT_EQ(names(local::definitions(CommandEffect::Read)), kRead);
    EXPECT_EQ(names(local::definitions(CommandEffect::Write)), kWrite);
    EXPECT_EQ(names(local::definitions(CommandEffect::Destructive)), kAll);
    EXPECT_EQ(names(local::definitions(CommandEffect::Unset)), kRead) << "unknown lists what read lists";

    // The remote /mcp: the catalog's tools within the ceiling, and the file tools within it.
    for (const auto& [ceiling, expected] : {std::pair{CommandEffect::Read, kRead}, std::pair{CommandEffect::Write, kWrite},
                                            std::pair{CommandEffect::Destructive, kAll}}) {
        Remote remote(ceiling);
        const auto tools = remote.list();
        EXPECT_EQ(fileToolsIn(tools), expected) << vh::protocols::shell::effectName(ceiling);
        EXPECT_TRUE(names(tools).contains("vh_help")) << "the catalog's tools are still listed";
    }

    // The local `vh mcp` has no ceiling: a server built with the hook the client gives lists every file tool.
    const vh::mcp::Catalog catalog;
    vh::mcp::Server server(catalog, [](const vh::mcp::Invocation&) { return vh::mcp::CommandOutput{}; }, "9.9.9",
                           CommandEffect::Destructive,
                           {.list = [](const CommandEffect c) { return local::definitions(c); },
                            .offers = [](const std::string& n) { return local::offers(n); },
                            .call = [](const std::string&, const json&) { return json::object(); }});
    const auto listed = (*server.handle({{"jsonrpc", "2.0"}, {"id", 1}, {"method", "tools/list"}}))["result"]["tools"];
    EXPECT_EQ(fileToolsIn(listed), kAll);
    // No catalog tool has a file tool's name, so neither can shadow the other.
    for (const auto& n : names(catalog.tools())) EXPECT_FALSE(vh::mcp::fs::parseTool(n)) << n;
}

TEST(McpFileTools, ACallAboveTheCeilingIsRefusedAndReportedBeforeAnythingRuns) {
    const json write{{"vault", "docs"}, {"path", "/a.txt"}, {"data", "x"}};
    const json del{{"vault", "docs"}, {"path", "/a.txt"}, {"confirm", {{"destructive", true}}}};
    for (const auto& [ceiling, tool, args] :
         {std::tuple{CommandEffect::Read, "fs_write", write}, std::tuple{CommandEffect::Read, "fs_delete", del},
          std::tuple{CommandEffect::Write, "fs_delete", del}, std::tuple{CommandEffect::Unset, "fs_list",
                                                                         json{{"vault", "docs"}, {"path", "/"}}}}) {
        Remote remote(ceiling);
        const auto result = remote.call(tool, args);
        EXPECT_TRUE(result.at("isError").get<bool>()) << tool;
        ASSERT_TRUE(result.contains("_meta")) << result.dump();
        EXPECT_TRUE(result.at("_meta").contains(std::string(vh::mcp::fs::kCeilingRefusalMeta))) << result.dump();
        ASSERT_EQ(remote.refused.size(), 1u) << tool;
        EXPECT_EQ(remote.refused.front().first, tool);
    }
}

TEST(McpFileTools, TheLargestWriteFitsTheLocalRequestFrame) {
    // Worst case: every byte a control character, which JSON text would send as six. It travels as base64.
    const std::string data(local::kLimits.write_max, '\x01');
    const std::string longName(vh::mcp::fs::kMaxNameBytes, '\x01');
    std::string path;
    while (path.size() + 1 + longName.size() <= vh::mcp::fs::kMaxPathBytes) path += "/" + longName;
    const json arguments{{"vault", std::string(vh::mcp::fs::kMaxVaultBytes, '\x01')},
                         {"path", path},
                         {"data", data},
                         {"replace_version", std::string(vh::mcp::fs::kMaxVersionBytes, '\x01')}};
    auto prepared = vh::mcp::fs::prepare("fs_write", arguments, local::options(CommandEffect::Destructive));
    ASSERT_TRUE(std::holds_alternative<vh::mcp::fs::Request>(prepared)) << std::get<json>(prepared).dump();
    const auto& request = std::get<vh::mcp::fs::Request>(prepared);
    const auto frame = local::request("fs_write", local::forwarded(request, arguments));
    EXPECT_GT(json(arguments).dump().size(), protocols::shell::SocketIO::kMaxFrameBytes) << "as text it would not fit";
    EXPECT_LE(frame.dump().size(), local::kLargestForwardedRequest);
    EXPECT_LT(frame.dump().size(), protocols::shell::SocketIO::kMaxFrameBytes);

    // Through a socket and the daemon's frame reader (1 MiB), then prepared again: the same bytes.
    int fds[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    std::thread sender([&] { EXPECT_TRUE(protocols::shell::SocketIO::send_json(fds[0], frame)); });
    const auto received = protocols::shell::SocketIO::recv_json(fds[1]);
    sender.join();
    ::close(fds[0]);
    ::close(fds[1]);
    const auto& call = received.at(std::string(local::kKey));
    auto again = vh::mcp::fs::prepare(call.at("tool").get<std::string>(), call.at("arguments"),
                                      local::options(CommandEffect::Destructive));
    ASSERT_TRUE(std::holds_alternative<vh::mcp::fs::Request>(again)) << std::get<json>(again).dump();
    EXPECT_EQ(std::get<vh::mcp::fs::Request>(again).data, data);
    EXPECT_EQ(std::get<vh::mcp::fs::Request>(again).path, request.path);
}

TEST(McpFileTools, TheDaemonChecksALocalCallAgain) {
    // What a client that skipped (or lied about) the check sends: answered by the daemon's own prepare, before any
    // account or vault is looked at (no user here: nothing may get further).
    const auto unconfirmed = protocols::mcp::files::callLocal(nullptr, "fs_delete", {{"vault", "1"}, {"path", "/a"}});
    EXPECT_TRUE(unconfirmed.at("isError").get<bool>());
    EXPECT_EQ(unconfirmed.at("structuredContent").at("needs_confirmation"), "destructive") << unconfirmed.dump();

    const auto badPath = protocols::mcp::files::callLocal(nullptr, "fs_read", {{"vault", "1"}, {"path", "a/../b"}});
    EXPECT_TRUE(badPath.at("isError").get<bool>());
    EXPECT_FALSE(badPath.contains("structuredContent"));

    const auto unknownField =
        protocols::mcp::files::callLocal(nullptr, "fs_list", {{"vault", "1"}, {"path", "/"}, {"node", "x"}});
    EXPECT_TRUE(unknownField.at("isError").get<bool>());

    const auto tooBig = protocols::mcp::files::callLocal(
        nullptr, "fs_write",
        {{"vault", "1"}, {"path", "/a"}, {"data", std::string(local::kLimits.write_max + 1, 'x')}});
    EXPECT_TRUE(tooBig.at("isError").get<bool>());

    // A well-formed call from no account is refused, never run.
    const auto noAccount = protocols::mcp::files::callLocal(nullptr, "fs_list", {{"vault", "1"}, {"path", "/"}});
    EXPECT_TRUE(noAccount.at("isError").get<bool>());
}

}
