// What a linked server may say about a package that is handed out for it (peer/ProxyLane.hpp), DB-free: everything that
// isn't exactly that is refused.
#include "peer/ProxyLane.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <set>
#include <tuple>
#include <vector>

namespace vh::test_proxy_lane {

using namespace vh::peer::proxy_lane;
using json = nlohmann::json;

json whole() {
    return {{"status", 200}, {"filename", "Für Oma & Opa: 50% \"mehr\" + 🎁 #2.zip"}, {"content_type", "application/zip"},
            {"etag", "\"z0f-9.a_B\""}, {"size", 100}, {"first", 0}, {"length", 100}};
}
// As it arrives: through text, where a number has the type its digits say.
json received(const json& j) { return json::parse(j.dump(-1, ' ', false, json::error_handler_t::ignore)); }
json with(json j, const char* field, json value) {
    j[field] = std::move(value);
    return j;
}

TEST(ProxyLane, AnAnswerSurvivesTheTripUnchanged) {
    auto part = with(with(with(whole(), "status", 206), "first", 40), "length", 60);
    for (const auto& j : {whole(), part, json{{"status", 304}, {"etag", "\"x\""}}, json{{"status", 416}, {"size", 100}},
                          json{{"status", 404}}, json{{"status", 409}}, json{{"status", 412}}, json{{"status", 429}}, json{{"status", 503}},
                          with(with(whole(), "size", 0), "length", 0)}) {
        const auto head = headFrom(received(j));
        ASSERT_TRUE(head) << j.dump();
        EXPECT_EQ(toJson(*head), received(j));
    }
}

TEST(ProxyLane, NothingElseIsAnAnswer) {
    const std::vector<json> wrong{
        json(), json::array(), json("200"), json::object(), {{"status", 200}}, {{"status", "200"}}, {{"status", 201}}, {{"status", 302}},
        {{"status", 500}}, {{"status", 304}}, {{"status", 416}},
        // a line of its own in the header, a path, no name, something that isn't text
        with(whole(), "filename", "a\r\nSet-Cookie: x"), with(whole(), "filename", "../a"), with(whole(), "filename", ""),
        with(whole(), "filename", ".."), with(whole(), "filename", "a\\b"), with(whole(), "filename", std::string(1025, 'a')),
        with(whole(), "filename", 7),
        with(whole(), "content_type", "text/html\r\nX: y"), with(whole(), "content_type", "zip"), with(whole(), "content_type", "text/html; charset=x"),
        with(whole(), "etag", "z0f"), with(whole(), "etag", "W/\"z0f\""), with(whole(), "etag", "\"a\"b\""), with(whole(), "etag", "\"a b\""),
        // sizes that don't fit each other
        with(whole(), "length", 99), with(whole(), "first", 1), with(whole(), "size", -1), with(whole(), "size", 1.5), with(whole(), "size", "100"),
        with(whole(), "size", 18446744073709551615ull),
        with(with(whole(), "status", 206), "length", 101), with(with(with(whole(), "status", 206), "first", 100), "length", 0),
        with(with(with(whole(), "status", 206), "first", 100), "length", 1), with(with(whole(), "status", 206), "first", 9223372036854775807ull)};
    ASSERT_TRUE(headFrom(received(whole())));
    for (const auto& j : wrong) EXPECT_FALSE(headFrom(received(j))) << j.dump();
    auto noText = received(whole());
    noText["filename"] = "\xff\xfe";
    EXPECT_FALSE(headFrom(noText));
}

TEST(ProxyLane, ASharePageMayAskForThisAndNothingElse) {
    const std::vector<std::tuple<std::string, std::string, Ask>> known{
        {"GET", "/download", Ask::Bytes}, {"HEAD", "/download/content", Ask::Bytes}, {"GET", "/preview/derived", Ask::Bytes},
        {"GET", "/preview", Ask::Little}, {"POST", "/preview/batch", Ask::Little}, {"GET", "/list", Ask::Little}, {"GET", "/metadata", Ask::Little},
        {"POST", "/upload/sessions", Ask::Little}, {"GET", "/upload/sessions/u-1", Ask::Little}, {"DELETE", "/upload/sessions/u-1", Ask::Little},
        {"POST", "/upload/sessions/u-1/finish", Ask::Little}, {"PUT", "/upload/sessions/u-1/files/f_1", Ask::Part}};
    for (const auto& [method, path, ask] : known) EXPECT_EQ(askOf(method, path), ask) << method << ' ' << path;
    const std::vector<std::pair<std::string, std::string>> none{
        {"GET", ""}, {"GET", "/"}, {"GET", "/download/"}, {"GET", "/download/link"}, {"GET", "/download/package"}, {"GET", "/download/conflict"},
        {"POST", "/download"}, {"GET", "/download?share=0"}, {"PUT", "/upload/text"}, {"PUT", "/upload/content"}, {"POST", "/upload"}, {"HEAD", "/preview"},
        {"GET", "/upload/sessions"}, {"PUT", "/upload/sessions/u/files"}, {"PUT", "/upload/sessions/u/files/f/x"}, {"PUT", "/upload/sessions/../files/f?x"},
        {"PUT", "/upload/sessions//files/f"}, {"PUT", "/upload/sessions/u%2F/files/f"}, {"GET", "/upload/sessionsx"}, {"GET", "/mcp"}, {"GET", "/health"},
        {"TRACE", "/list"}, {"get", "/list"}};
    for (const auto& [method, path] : none) EXPECT_FALSE(askOf(method, path)) << method << ' ' << path;
    for (const std::string name : {"entry", "path", "size", "page", "offset"}) EXPECT_TRUE(passesOn(name)) << name;
    for (const std::string name : {"", "share", "vault", "vault_id", "t", "via", "token", "Path"}) EXPECT_FALSE(passesOn(name)) << name;
}

TEST(ProxyLane, ARequestNumberIsRandomAndHasOneSpelling) {
    std::set<std::string> seen;
    for (int i = 0; i < 100; ++i) seen.insert(newRequest());
    EXPECT_EQ(seen.size(), 100u);
    const auto request = *seen.begin();
    EXPECT_EQ(request.size(), 32u);
    EXPECT_EQ(parseTarget(target(request)), request);
    auto upper = request;
    upper[0] = 'A';
    for (const auto& bad : {std::string("/peer/proxy/"), "/peer/proxy/" + request + "0", "/peer/proxy/" + request + "?x=1",
                            "/peer/proxy/" + upper, "/peer/proxy/../" + request, "/peer/object/" + request, std::string()})
        EXPECT_FALSE(parseTarget(bad)) << bad;
}

TEST(ProxyLane, AnAddressIsHttpsAndNothingBehindIt) {
    EXPECT_EQ(publicAddress(" https://Files.Example.com/ "), "https://files.example.com");
    EXPECT_EQ(publicAddress("https://files.example.com:8443"), "https://files.example.com:8443");
    EXPECT_EQ(publicAddress("https://xn--bcher-kva.example"), "https://xn--bcher-kva.example");
    for (const std::string bad : {"", "files.example.com", "http://files.example.com", "https://", "https://files.example.com/x",
                                  "https://files.example.com?x", "https://files.example.com#x", "https://a@files.example.com",
                                  "https://files.example.com:", "https://files.example.com:0", "https://files.example.com:99999",
                                  "https://files.example.com:8x", "https://a b", "https://a\nb", "https://.example.com", "https://a..b",
                                  "https://bücher.example", "javascript:alert(1)"})
        EXPECT_FALSE(publicAddress(bad)) << bad;
    EXPECT_FALSE(publicAddress("https://" + std::string(200, 'a')));
}

}
