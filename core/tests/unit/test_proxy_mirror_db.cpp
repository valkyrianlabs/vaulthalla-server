// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Packages handed out by a linked server (design/sharing/proxy-mirror.md). This process is both servers: `front`, where
// the visitor comes, and `home`, which has the files. Everything between them is real except the network: what one sends the
// other goes through a function here. The invariants of the design are the tests below.
#include "../helpers/packages_suite.hpp"
#include "../helpers/parity.hpp"
#include "../helpers/recovery_provider_harness.hpp"
#include "db/query/peer/Peer.hpp"
#include "notifications/ShareQuota.hpp"
#include "ops/FsRestore.hpp"
#include "ops/Peers.hpp"
#include "ops/ProxyMirror.hpp"
#include "peer/Links.hpp"
#include "peer/ProxyLane.hpp"
#include "peer/ProxyLinks.hpp"
#include "peer/Peer.hpp"
#include "protocols/device/Endpoints.hpp"
#include "protocols/http/handler/Handlers.hpp"
#include "protocols/proxy/Front.hpp"
#include "protocols/proxy/Home.hpp"
#include "protocols/shell/Router.hpp"
#include "protocols/shell/commands/all.hpp"
#include "audit/Trail.hpp"
#include "protocols/ws/core/Refusal.hpp"
#include "protocols/ws/handler/PeerProxy.hpp"
#include "protocols/ws/handler/share/Links.hpp"
#include "protocols/ws/handler/share/Sessions.hpp"
#include "share/Address.hpp"
#include "share/Link.hpp"
#include "share/Through.hpp"
#include "share/Quota.hpp"
#include "share/Traffic.hpp"
#include "share/Transfers.hpp"
#include "storage/s3/provider/Registry.hpp"
#include "usage/include/UsageManager.hpp"
#include "vault/model/S3Vault.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <thread>

namespace vh::test_packages_db {

namespace front = protocols::proxy::front;
namespace home = protocols::proxy::home;
namespace lane = peer::proxy_lane;
using Peers = db::query::peer::Peers;
using namespace std::chrono_literals;

class ProxyMirrorTest : public PackagesDbTest {
protected:
    using Links = protocols::ws::handler::share::Links;

    static constexpr const char* kAddress = "https://files.example.com";
    static constexpr const char* kSecond = "https://files.example.org";

    // A power user who may also send through a linked server, which no built-in role includes.
    static constexpr const char* kThrough = "sends_through_servers";
    static constexpr const char* kFilesRight = "vault.fs.files.share.through_server";
    static constexpr const char* kFoldersRight = "vault.fs.directories.share.through_server";

    static void SetUpTestSuite() {
        PackagesDbTest::SetUpTestSuite();
        if (skipTests) return;
        (void)ops::roles::createVaultRole(superUser, {.name = kThrough, .from = ops::roles::Ref("power_user"),
                                                      .permissions = {.changes = {{kFilesRight, true}, {kFoldersRight, true}}}});
    }

    peer::Record homeRow, frontRow;                 // as front knows home, and as home knows front
    peer::Principal homeCaller, frontCaller;        // who is at the other end of a connection
    std::vector<std::thread> senders;
    std::mutex mutex;
    std::vector<std::string> asked;                 // commands front sent
    std::atomic<int> connections{0};                // bodies home opened a connection for
    std::atomic<uint64_t> pulled{0};                // bytes home gave to those connections
    std::atomic<uint64_t> breakAfter{UINT64_MAX};   // the connection fails here
    std::atomic<bool> away{false}, neverConnects{false};
    share::through::Reach reach{share::through::Reach::Ready};  // the other server, as the link service would say
    std::atomic<bool> stalls{false};                // the connection stands, and nothing comes
    std::function<json(json)> tamper;               // what a home that can't be trusted answers
    std::optional<uint64_t> announced;              // a body length other than the answer's

    static void withPublicAddresses(const std::vector<std::string>& addresses) {
        auto next = config::Registry::get();
        next.sharing.public_urls = addresses;
        config::Registry::set(next);
    }
    // Front's line of the "Share through" menu, null without one.
    [[nodiscard]] json optionOf(const json& options) const {
        for (const auto& server : options["servers"])
            if (server["node_id"] == frontRow.node_id) return server;
        return nullptr;
    }
    [[nodiscard]] static std::string refusal(const std::function<void()>& work) {
        try {
            work();
            return "";
        } catch (...) {
            return protocols::ws::core::describeCurrentError().data.value("code", "none");
        }
    }
    [[nodiscard]] static peer::Record link(const std::string& name, const std::string& node) {
        db::query::peer::NewPeer row{.node_id = node, .name = name};
        static std::atomic<unsigned> count{0};
        const auto digits = std::to_string(1000000 + ++count);
        row.spki_sha256 = std::string(64 - digits.size(), 'e') + digits;
        row.wrap_public_key.fill(3);
        return Peers::insert(row);
    }
    [[nodiscard]] static peer::Principal principalOf(const peer::Record& row) {
        return {.peer_id = row.id, .node_id = row.node_id, .name = row.name, .spki_hex = row.spki_sha256};
    }
    void refresh() {
        homeRow = *Peers::byId(homeRow.id);
        frontRow = *Peers::byId(frontRow.id);
    }

    void SetUp() override {
        PackagesDbTest::SetUp();
        if (IsSkipped()) return;
        giveRole(sender, kThrough);
        // Home is this server, so it has this server's own node id: what a link says has to lead there.
        homeRow = link("home", protocols::device::endpoints::nodeId());
        frontRow = link("front", "front-" + vh::test::uniqueTag('n'));
        homeCaller = principalOf(homeRow);
        frontCaller = principalOf(frontRow);
        Peers::setProxy(homeRow.id, {.serve = true, .allow = false});
        Peers::setProxy(frontRow.id, {.allow = true});
        (void)Peers::setProxyOffer(frontRow.id, true, std::nullopt, {kAddress, kSecond});
        refresh();
        share::through::setReachForTesting([this](uint32_t) { return reach; });
        peer::proxy_links::forgetForTesting();
        share::traffic::Meter::instance()->forgetForTesting();
        front::setPatienceForTesting(5s);
        front::resetLimitsForTesting();
        front::setRequestForTesting([this](const uint32_t peerId, const std::string& command, json payload, std::chrono::milliseconds) {
            return toHome(peerId, command, std::move(payload));
        });
        home::setSendForTesting([this](const peer::Record& to, const peer::object::RawRequest& request, const peer::object::FetchOptions& options,
                                       const peer::object::HeaderSink& onHeader, const peer::object::BodySink& onBody) {
            return request.method == "GET" ? fromFront(to, request, onHeader, onBody) : toFront(to, request, options);
        });
    }
    void TearDown() override {
        if (skipTests) return;
        front::cancel(homeRow.id);
        for (auto& sender : senders) sender.join();
        for (const auto& row : Peers::listLive()) (void)Peers::revoke(row.id);  // the next test makes its own
        front::setRequestForTesting({});
        home::setSendForTesting({});
        front::setPatienceForTesting(front::kPatience);
        share::through::setReachForTesting({});
        PackagesDbTest::TearDown();
    }

    // The link: front's request, answered as home's websocket would.
    [[nodiscard]] std::optional<front::Reply> toHome(const uint32_t peerId, const std::string& command, json payload) {
        EXPECT_EQ(peerId, homeRow.id);
        {
            std::scoped_lock lock(mutex);
            asked.push_back(command);
        }
        if (away) return std::nullopt;
        auto promise = std::make_shared<std::promise<front::Reply>>();
        auto answer = promise->get_future();
        std::unique_lock lock(mutex);
        senders.emplace_back([this, promise, command, payload = std::move(payload)] {
            bool answered = false;
            const auto reply = [&](json data) {
                answered = true;
                promise->set_value({.ok = true, .data = tamper ? tamper(std::move(data)) : std::move(data), .code = {}});
            };
            try {
                if (command == lane::kVisit) reply(home::visit(frontCaller, payload));
                else if (command == lane::kLinks) reply(home::links(frontCaller));
                else if (command == lane::kRefused) reply(home::refused(frontCaller, payload));
                else home::fetch(frontCaller, payload, reply);
            } catch (...) {
                if (!answered) promise->set_value({.ok = false, .data = {}, .code = protocols::ws::core::describeCurrentError().data.value("code", "")});
            }
        });
        lock.unlock();
        return answer.get();
    }

    // The connection home opens: its request, answered as front's device listener would.
    [[nodiscard]] peer::object::FetchResult toFront(const peer::Record& to, const peer::object::RawRequest& request,
                                                    const peer::object::FetchOptions& options) {
        EXPECT_EQ(to.id, frontRow.id);
        ++connections;
        if (neverConnects) return {};
        request_ = request.target;
        uint64_t given = 0;
        const front::Pull pull = [&](const std::span<char> out) -> std::size_t {
            if (given == *request.bodyLength) return 0;
            if (options.cancelled && options.cancelled()) throw std::runtime_error("cancelled");
            if (given >= breakAfter) throw std::runtime_error("the connection broke");
            while (stalls && given > 0) std::this_thread::sleep_for(20ms);
            const auto n = request.body(std::span(reinterpret_cast<uint8_t*>(out.data()), std::min<std::size_t>(out.size(), 64 * 1024)));
            if (n == 0) throw std::runtime_error("the sender closed the connection");
            given += n;
            pulled += n;
            return n;
        };
        try {
            const auto response = front::receive(put(request.target), homeCaller, announced ? announced : request.bodyLength, pull);
            const auto code = std::visit([](const auto& res) { return static_cast<unsigned>(res.result_int()); }, response);
            return {.status = peer::object::FetchStatus::Complete, .http_status = code};
        } catch (const std::exception& e) {
            return {.status = peer::object::FetchStatus::Interrupted, .error = e.what()};
        }
    }
    // And the other way: what a visitor uploads, as front's device listener gives it out.
    [[nodiscard]] peer::object::FetchResult fromFront(const peer::Record& to, const peer::object::RawRequest& request,
                                                      const peer::object::HeaderSink& onHeader, const peer::object::BodySink& onBody) {
        EXPECT_EQ(to.id, frontRow.id);
        ++connections;
        request_ = request.target;
        auto response = front::receive({verb::get, request.target, 11}, homeCaller, std::nullopt, {});
        const auto code = std::visit([](const auto& res) { return static_cast<unsigned>(res.result_int()); }, response);
        auto* stream = std::get_if<model::preview::StreamResponse>(&response);
        if (!onHeader({.status = code, .contentLength = stream ? std::optional(stream->length) : std::nullopt}) || !stream)
            return {.status = peer::object::FetchStatus::Interrupted, .http_status = code};
        std::array<uint8_t, 64 * 1024> buffer{};
        uint64_t got = 0;
        try {
            while (got < stream->length) {
                if (got >= breakAfter) throw std::runtime_error("the connection broke");
                const auto n = stream->reader->read(got, buffer);
                if (n == 0) throw std::runtime_error("the visitor left");
                if (!onBody(std::span(buffer).first(n))) throw std::runtime_error("not wanted");
                got += n;
            }
        } catch (const std::exception& e) {
            return {.status = peer::object::FetchStatus::Interrupted, .http_status = 200, .error = e.what()};
        }
        return {.status = peer::object::FetchStatus::Complete, .http_status = 200};
    }
    std::string request_;

    [[nodiscard]] static request put(const std::string& target) { return request{verb::put, target, 11}; }

    [[nodiscard]] std::string via(const std::string& token) const { return token + "&via=" + homeRow.node_id; }
    [[nodiscard]] share::through::Place atFront(std::optional<std::string> address = {}) const {
        return {.server = frontRow.node_id, .address = std::move(address)};
    }
    [[nodiscard]] Sent sendThroughFront(const std::vector<std::string>& rules, packages::Changes changes = {}) const {
        changes.place = atFront();
        return send(rules, std::move(changes));
    }
    [[nodiscard]] json page(const std::string& step, json payload, const std::string& address = "203.0.113.7") const {
        return front::ask(homeRow.node_id, step, payload, {.address = address, .user_agent = "package-test"});
    }
    [[nodiscard]] std::string refusalOf(const std::string& step, const json& payload) const {
        try {
            (void)page(step, payload);
            return "";
        } catch (...) {
            return protocols::ws::core::describeCurrentError().data.value("code", "none");
        }
    }
    [[nodiscard]] std::size_t requests() {
        std::scoped_lock lock(mutex);
        return asked.size();
    }
    static void waitFor(const std::function<bool()>& done, const char* what) {
        for (int i = 0; i < 250 && !done(); ++i) std::this_thread::sleep_for(20ms);
        EXPECT_TRUE(done()) << what;
    }

    // A file bigger than anything that is held on the way, and a package of it.
    static constexpr std::size_t kBig = 3 * 1024 * 1024;
    [[nodiscard]] Sent sendBig() const {
        std::string text(kBig, '\0');
        for (std::size_t i = 0; i < text.size(); ++i) text[i] = static_cast<char>('a' + (i * 7 + i / 4096) % 26);
        write("/big.bin", text);
        return sendThroughFront({"+/big.bin"});
    }
    [[nodiscard]] static model::preview::StreamResponse streamOf(model::preview::Response&& response) {
        auto* stream = std::get_if<model::preview::StreamResponse>(&response);
        if (!stream || !stream->reader) throw std::runtime_error("no body");
        return std::move(*stream);
    }
};

TEST_F(ProxyMirrorTest, TheVisitorGetsWhatHomeWouldGive) {
    const auto sent = sendThroughFront({"+/films", "+/other/notes.txt"}, {.name = "Christmas 1999", .recipient = "Oma", .sender = "Alex"});
    const auto there = page("open", {{"token", sent.token}});
    auto here = openPage(sent.token);
    here["package"]["download_path"] = "/download/package?via=" + homeRow.node_id + "&t=" + sent.token;
    EXPECT_EQ(there, here);
    EXPECT_EQ(problemsOf("package.public.open", there), "");

    EXPECT_EQ(unpacked(via(sent.token)), unpacked(sent.token));
    const auto direct = open(sent.token), passed = open(via(sent.token));
    EXPECT_EQ(passed.code, direct.code);
    EXPECT_EQ(passed.disposition, direct.disposition);
    EXPECT_EQ(passed.etag, direct.etag);
    EXPECT_EQ(passed.body, direct.body);

    // It goes on where it broke off, and says so when it became another one.
    const Headers rest{{field::range, "bytes=20-"}, {field::if_range, direct.etag}};
    const auto part = open(via(sent.token), rest);
    EXPECT_EQ(part.code, status::partial_content);
    EXPECT_TRUE(std::ranges::equal(part.body, std::span(direct.body).subspan(20)));
    EXPECT_EQ(open(via(sent.token), {{field::range, "bytes=20-"}, {field::if_range, "\"other\""}}).code, status::ok);
    EXPECT_EQ(open(via(sent.token), {{field::range, "bytes=20-"}, {field::if_match, "\"other\""}}).code, status::precondition_failed);
    EXPECT_EQ(open(via(sent.token), {{field::range, "bytes=99999-"}}).code, status::range_not_satisfiable);
    EXPECT_EQ(open(via(sent.token), {{field::if_none_match, direct.etag}}).code, status::not_modified);
}

TEST_F(ProxyMirrorTest, TheHeaderIsFrontsOwnAndTheSame) {
    const auto sent = sendThroughFront({"+/films"});
    for (const auto method : {verb::get, verb::head})
        for (const auto& headers : {Headers{}, Headers{{field::range, "bytes=5-9"}}, Headers{{field::range, "bytes=99999-"}}}) {
            const auto fields = [](const model::preview::Response& response) {
                return std::visit([](const auto& res) {
                    std::map<std::string, std::string> out;
                    for (const auto& f : res) out[std::string(f.name_string())] = std::string(f.value());
                    out["status"] = std::to_string(res.result_int());
                    if constexpr (requires { res.headOnly; }) out["length"] = std::to_string(res.length) + (res.headOnly ? " head" : "");
                    return out;
                }, response);
            };
            auto direct = fields(ask(sent.token, headers, method)), passed = fields(ask(via(sent.token), headers, method));
            EXPECT_EQ(passed.erase("Content-Security-Policy"), 1u);
            direct.erase("Content-Security-Policy");
            if (direct["status"] == "416") for (auto* f : {&direct, &passed}) f->erase("ETag"), f->erase("Content-Type");
            EXPECT_EQ(passed, direct);
        }
    // Asked only what it is: no body, no connection.
    const auto before = connections.load();
    (void)ask(via(sent.token), {}, verb::head);
    EXPECT_EQ(connections, before);
}

TEST_F(ProxyMirrorTest, AnyNameArrives) {
    const std::string film = "Oma's \"Film\" #1 – 100% & more + less.mkv";
    write("/" + film, "film");
    const auto sent = sendThroughFront({"+/" + film});
    EXPECT_EQ(open(via(sent.token)).disposition, open(sent.token).disposition);
    EXPECT_NE(open(via(sent.token)).disposition.find("Oma%27s%20%22Film%22%20#1%20%E2%80%93%20100%25%20&%20more%20+%20less.mkv"), std::string::npos);
    const auto name = "Für Oma & Opa: 50% \"mehr\" + 🎁 #2/3";
    const auto archive = sendThroughFront({"+/" + film, "+/films"}, {.name = name});
    EXPECT_EQ(page("open", {{"token", archive.token}})["package"]["name"], name);
    EXPECT_EQ(open(via(archive.token)).disposition, open(archive.token).disposition);
    EXPECT_EQ(unpacked(via(archive.token)), unpacked(archive.token));
}

TEST_F(ProxyMirrorTest, HomeMakesAndChecksTheCode) {
    auto withEmail = config;
    withEmail.email.enabled = true;
    withEmail.email.provider = config::EmailProviderKind::Resend;
    config::Registry::set(withEmail);
    const auto outbox = std::make_shared<Outbox>();
    Visitor::setManagerFactoryForTesting([&] { return std::make_shared<share::Manager>(share::ManagerOptions{.challenge_code_sender = outbox}); });
    const auto sent = sendThroughFront({"+/films"}, {.emails = std::vector<std::string>{"oma@example.com"}});
    const json link{{"token", sent.token}};

    // Front learns no more than the visitor: that an address is wanted.
    EXPECT_EQ(page("open", link), (json{{"status", "email_required"}}));
    EXPECT_EQ(open(via(sent.token)).code, status::not_found);
    auto question = link;
    question["email"] = "stranger@example.com";
    (void)page("code", question);
    EXPECT_TRUE(outbox->sent.empty());
    question["email"] = "oma@example.com";
    const auto challenge = page("code", question);
    ASSERT_EQ(outbox->sent.size(), 1u);
    EXPECT_EQ(problemsOf("package.public.code", challenge), "");
    const std::string session = challenge["session_token"];
    EXPECT_EQ(open(via(session)).code, status::not_found);

    auto answer = link;
    answer.update(challenge);
    answer["code"] = outbox->sent[0].code == "000000" ? "000001" : "000000";
    EXPECT_EQ(refusalOf("confirm", answer), "package_code_refused");
    answer["code"] = outbox->sent[0].code;
    const auto opened = page("confirm", answer);
    EXPECT_EQ(opened["package"]["download_path"], "/download/package?via=" + homeRow.node_id + "&t=" + session);
    EXPECT_EQ(unpacked(via(session)).size(), 4u);
    EXPECT_EQ(page("open", {{"token", sent.token}, {"session_token", session}})["status"], "ready");

    // However many addresses the other server says its visitors have, a package's codes run out.
    std::size_t refused = 0;
    for (int i = 0; i < 80; ++i) try {
            (void)page("code", question, "198.51.100." + std::to_string(i));
        } catch (const ops::Conflict&) {
            ++refused;
        }
    EXPECT_GE(refused, 20u);
}

// Invariant 1: with either switch off, or for a package that wasn't given to that server, nothing is served.
TEST_F(ProxyMirrorTest, OnlyWhatWasGivenToItIsHandedOut) {
    const auto sent = sendThroughFront({"+/films"});
    const auto kept = send({"+/films"});
    const auto closed = [&](const std::string& token, const char* why) {
        const auto before = connections.load();
        EXPECT_EQ(refusalOf("open", {{"token", token}}), "package_unavailable") << why;
        EXPECT_EQ(open(via(token)).code, status::not_found) << why;
        EXPECT_EQ(connections, before) << why;
    };
    closed(kept.token, "a package of home's own address");
    EXPECT_EQ(codeOf(kept.token), status::ok);
    const auto third = link("third", "third-" + vh::test::uniqueTag('n'));
    Peers::setProxy(third.id, {.allow = true});
    (void)Peers::setProxyOffer(third.id, true, std::nullopt, {"https://third.example.com"});
    closed(send({"+/films"}, {.place = share::through::Place{.server = third.node_id}}).token, "a package given to another server");
    closed("vhs_nonsense", "no link at all");
    for (const auto& node : {std::string(), std::string("nobody"), frontRow.node_id})
        EXPECT_EQ(open(sent.token + "&via=" + node).code, status::not_found) << node;

    Peers::setProxy(frontRow.id, {.allow = false});
    closed(sent.token, "home's switch is off");
    EXPECT_EQ(codeOf(sent.token), status::ok) << "at home's own address it still works";
    Peers::setProxy(frontRow.id, {.allow = true});
    EXPECT_EQ(open(via(sent.token)).code, status::ok);

    const auto before = requests();
    Peers::setProxy(homeRow.id, {.serve = false});
    closed(sent.token, "front's switch is off");
    EXPECT_EQ(requests(), before) << "home isn't even asked";
    Peers::setProxy(homeRow.id, {.serve = true});

    packages::setPaused(sender, sent.id, true);
    closed(sent.token, "paused");
    packages::setPaused(sender, sent.id, false);
    (void)packages::update(sender, sent.id, {.place = share::through::Place{}});
    closed(sent.token, "taken back");
    (void)Peers::revoke(frontRow.id);
    closed(sent.token, "unlinked");
}

// Invariant 2: a linked server can ask for a package's page and download, and for nothing else.
TEST_F(ProxyMirrorTest, NothingElseCanBeAskedFor) {
    const auto sent = sendThroughFront({"+/films"});
    const json visitor{{"address", "203.0.113.7"}, {"user_agent", "x"}};
    const auto refusal = [&](const json& payload, const bool fetch = true) -> std::string {
        bool answered = false;
        try {
            if (fetch) home::fetch(frontCaller, payload, [&](const json& a) { answered = a["head"]["status"] == 200; });
            else answered = home::visit(frontCaller, payload)["status"] == "ready";
            return answered ? "" : "not ok";
        } catch (...) {
            return protocols::ws::core::describeCurrentError().data.value("code", "none");
        }
    };
    const json good{{"request", std::string(32, 'a')}, {"method", "HEAD"}, {"token", sent.token}, {"visitor", visitor}};
    EXPECT_EQ(refusal(good), "");
    const auto changed = [&](const char* field, json value) {
        auto out = good;
        out[field] = std::move(value);
        return out;
    };
    EXPECT_EQ(refusal(changed("method", "PUT")), "invalid");
    EXPECT_EQ(refusal(changed("request", "../../x")), "invalid");
    EXPECT_EQ(refusal(changed("range", "bytes=0-\r\nCookie: refresh=x")), "invalid");
    EXPECT_EQ(refusal(changed("visitor", nullptr)), "invalid");
    // The token is the only thing that says what is wanted, and it can't turn into another request.
    for (const auto* token : {"x&path=/private.txt&vault_id=1", "x HTTP/1.1", "../content", "%2e%2e"}) EXPECT_EQ(refusal(changed("token", token)), "package_unavailable");
    auto step = json{{"step", "../fs.dir.list"}, {"token", sent.token}, {"visitor", visitor}};
    EXPECT_EQ(refusal(step, false), "invalid");
    step["step"] = "open";
    EXPECT_EQ(refusal(step, false), "");
    // Whoever is at the other end is who the connection's key says, as the row is now.
    auto stranger = frontCaller;
    stranger.spki_hex = std::string(64, 'f');
    EXPECT_THROW((void)home::visit(stranger, step), ops::Refused);
}

// Invariant 3: a request number is good once, for the server it was given to, while its visitor waits.
// A visitor's question goes over the link that everything else between the two servers uses too.
TEST_F(ProxyMirrorTest, OnlyThePagesQuestionsGoOverTheLink) {
    const auto sent = sendThroughFront({"+/films"});
    std::vector<json> frames;
    front::setRequestForTesting([&](const uint32_t peerId, const std::string& command, json payload, std::chrono::milliseconds) {
        frames.push_back(payload);
        return toHome(peerId, command, std::move(payload));
    });
    EXPECT_EQ(page("open", {{"token", sent.token}, {"via", homeRow.node_id}, {"junk", json::array({1e9, 1e9})}})["status"], "ready");
    ASSERT_EQ(frames.size(), 1u);
    std::set<std::string> fields;
    for (const auto& [name, _] : frames[0].items()) fields.insert(name);
    EXPECT_EQ(fields, (std::set<std::string>{"step", "token", "visitor"}));
    EXPECT_EQ(refusalOf("open", {{"token", std::string(257, 'x')}}), "invalid");
    EXPECT_EQ(refusalOf("open", {{"token", json::array()}}), "invalid");
    EXPECT_EQ(refusalOf("code", {{"token", sent.token}, {"email", std::string(400, 'x')}}), "invalid");
    EXPECT_EQ(refusalOf("confirm", {{"token", sent.token}}), "invalid");
    EXPECT_EQ(frames.size(), 1u) << "nothing of that was asked";
}

// One visitor can't take the others' turn, with made-up links, from many addresses of one connection.
TEST_F(ProxyMirrorTest, OneVisitorCannotCrowdOutTheOthers) {
    const auto sent = sendThroughFront({"+/films"});
    const auto from = [&](const std::string& address) {
        try {
            return page("open", {{"token", sent.token}}, address)["status"].get<std::string>();
        } catch (const ops::Conflict&) {
            return std::string("busy");
        }
    };
    std::mutex gate;
    std::condition_variable cv;
    int waiting = 0;
    bool let = false;
    front::setRequestForTesting([&](const uint32_t peerId, const std::string& command, json payload, std::chrono::milliseconds) {
        std::unique_lock lock(gate);
        if (!let) {
            ++waiting;
            cv.notify_all();
            cv.wait(lock, [&] { return let; });
        }
        lock.unlock();
        return toHome(peerId, command, std::move(payload));
    });
    std::vector<std::thread> pages;
    for (int i = 0; i < 4; ++i) pages.emplace_back([&, i] { EXPECT_EQ(from("2001:db8:1:2::" + std::to_string(i + 1)), "ready"); });
    {
        std::unique_lock lock(gate);
        cv.wait(lock, [&] { return waiting == 4; });
    }
    EXPECT_EQ(from("2001:db8:1:2:ffff::9"), "busy");
    pages.emplace_back([&] { EXPECT_EQ(from("2001:db8:1:3::1"), "ready"); });
    {
        std::unique_lock lock(gate);
        cv.wait(lock, [&] { return waiting == 5; });
        let = true;
        cv.notify_all();
    }
    for (auto& p : pages) p.join();

    front::resetLimitsForTesting();
    int answered = 0;
    while (from("2001:db8:5::" + std::to_string(answered + 1)) != "busy" && answered < 200) ++answered;
    EXPECT_EQ(answered, 120) << "one network, however many addresses it asks from";
}

// A paired device's listener names no visitor, so nothing is passed on there.
TEST_F(ProxyMirrorTest, ItIsNotServedToPairedDevices) {
    const auto sent = sendThroughFront({"+/films"});
    EXPECT_EQ(codeOf(via(sent.token)), status::ok);
    const access::DevicePrincipalScope device(sessionOf(sender));
    const auto before = requests();
    EXPECT_EQ(codeOf(via(sent.token)), status::not_found);
    EXPECT_EQ(requests(), before);
}

TEST_F(ProxyMirrorTest, ARequestNumberIsGoodOnce) {
    const auto sent = sendBig();
    auto stream = streamOf(ask(via(sent.token)));
    const auto refused = [&](const std::string& target, const peer::Principal& caller, const std::optional<uint64_t> length = kBig) {
        bool read = false;
        const auto response = front::receive(put(target), caller, length, [&](std::span<char>) -> std::size_t {
            read = true;
            return 0;
        });
        EXPECT_FALSE(read) << target;
        return std::visit([](const auto& res) { return res.result() == status::not_found; }, response);
    };
    EXPECT_TRUE(refused(request_, homeCaller)) << "used already";
    EXPECT_TRUE(refused(lane::target(lane::newRequest()), homeCaller)) << "nobody waits";
    EXPECT_TRUE(refused("/peer/proxy/x", homeCaller));

    // One that is waited for: another server can't answer it, nor can a body without a length.
    stream.reader.reset();
    neverConnects = true;
    auto waiting = std::async(std::launch::async, [&] { return open(via(sent.token)).code; });
    waitFor([&] { return connections == 2; }, "home was asked again");
    const auto expected = [&] {
        std::scoped_lock lock(mutex);
        return asked.size();
    }();
    EXPECT_GE(expected, 2u);
    EXPECT_EQ(waiting.get(), status::service_unavailable) << "home never came";
}

// Invariant 4: no header and no text of home's reaches the visitor but the ones that are checked.
TEST_F(ProxyMirrorTest, AHomeThatMakesThingsUpIsNotBelieved) {
    const auto sent = sendThroughFront({"+/films"});
    tamper = [](json data) {
        if (data.contains("head")) data["head"]["filename"] = "x\r\nSet-Cookie: refresh=1";
        return data;
    };
    EXPECT_EQ(open(via(sent.token)).code, status::service_unavailable);
    tamper = [](json data) {
        data["head"]["set-cookie"] = "refresh=1";
        data["head"]["content_type"] = "text/html";
        return data;
    };
    const auto response = ask(via(sent.token), {}, verb::head);
    std::visit([](const auto& res) {
        EXPECT_EQ(res[field::set_cookie], "");
        // Never a page of this server's: saved, not shown, and with no rights if a browser showed it after all.
        EXPECT_TRUE(res[field::content_disposition].starts_with("attachment"));
        EXPECT_EQ(res["Content-Security-Policy"], "sandbox; default-src 'none'");
        EXPECT_EQ(res["X-Content-Type-Options"], "nosniff");
    }, response);

    tamper = [](json data) {
        data["package"]["download_path"] = "https://evil.example/";
        data["package"]["extra"] = "<script>";
        return data;
    };
    const auto shown = page("open", {{"token", sent.token}});
    EXPECT_FALSE(shown["package"].contains("extra"));
    EXPECT_EQ(shown["package"]["download_path"], "/download/package?via=" + homeRow.node_id + "&t=" + sent.token);
    for (const auto& lie : std::vector<std::function<json(json)>>{
             [](json) { return json("ready"); }, [](json d) { d["download_token"] = "vhs_other"; return d; },
             [](json d) { d["package"].erase("items"); return d; }, [](json d) { d["package"]["message"] = std::string(100000, 'x'); return d; },
             [](json d) { d["status"] = "signed_in"; return d; }}) {
        tamper = lie;
        EXPECT_EQ(refusalOf("open", {{"token", sent.token}}), "proxy_away");
    }
    // A body of another length than its answer said.
    tamper = {};
    announced = 5;
    EXPECT_EQ(open(via(sent.token)).code, status::service_unavailable);
}

// Invariant 5: an answer that ends early never looks complete. (What the visitor's connection does then is
// http::Session::write_stream's: it closes with bytes owed.)
// A vault whose files are only in an archive class of its (in-memory) bucket.
struct Archive : test_support::recovery_provider::ProviderHarness {
    static VFixture with(const UserPtr& admin, const std::vector<std::string>& paths) {
        superUser = admin;
        auto f = versionedVault();
        std::static_pointer_cast<vault::model::S3Vault>(f.engine->vault)->onlyRemote().storage_tier_id = "glacier";
        f.engine->setS3ProviderProfileForTesting(storage::s3::provider::resolve(vault::model::S3Provider::AWS));
        for (const auto& path : paths) (void)put(f, path, "content of " + path);
        (void)runPass(f);
        for (const auto& path : paths) evict(f, path);
        return f;
    }
};

// It would break the download off in the middle, so it is said before the first byte: at home's own address and at front's.
TEST_F(ProxyMirrorTest, AnArchivedFileIsSaidAndNothingBreaksOff) {
    const auto f = Archive::with(superUser, {"/tapes/one.mkv", "/tapes/two.mkv"});
    engine = f.engine;
    giveRole(sender, kThrough);
    write("/tapes/here.txt", "still here");
    const auto folder = sendThroughFront({"+/tapes"}), film = sendThroughFront({"+/tapes/one.mkv"}), rest = sendThroughFront({"+/tapes/here.txt"});
    f.bucket->resetCounters();
    for (const auto& token : {folder.token, via(folder.token), film.token, via(film.token)})
        for (const auto method : {verb::get, verb::head}) {
            const auto answer = ask(token, {}, method);
            const auto* text = std::get_if<string_response>(&answer);
            ASSERT_TRUE(text) << token;
            EXPECT_EQ(text->result(), status::conflict);
            EXPECT_NE(text->body().find("archived in cloud storage"), std::string::npos) << text->body();
        }
    EXPECT_EQ(connections, 0);
    EXPECT_EQ(f.bucket->counters().body_gets, 0u);
    EXPECT_EQ(page("open", {{"token", folder.token}})["status"], "ready") << "the page says what it is";
    EXPECT_EQ(open(via(rest.token)).code, status::ok) << "nothing else of the vault is held up by it";

    // Restored, the same links work.
    (void)ops::fs::restore(superUser, {.vault_id = f.vault->id, .path = "/tapes", .days = 3, .bulk = true, .send = true});
    for (const auto* key : {"tapes/one.mkv", "tapes/two.mkv"}) f.bucket->finishRestore(key);
    const Contents all{{"tapes/", "<dir>"}, {"tapes/one.mkv", "content of /tapes/one.mkv"}, {"tapes/two.mkv", "content of /tapes/two.mkv"},
                       {"tapes/here.txt", "still here"}};
    EXPECT_EQ(unpacked(via(folder.token)), all);
    EXPECT_EQ(unpacked(folder.token), all);
}

TEST_F(ProxyMirrorTest, ABrokenConnectionIsAFailedDownload) {
    const auto sent = sendBig();
    breakAfter = kBig / 2;
    auto stream = streamOf(ask(via(sent.token)));
    EXPECT_EQ(stream.length, kBig);
    std::vector<uint8_t> buffer(64 * 1024);
    uint64_t got = 0;
    EXPECT_THROW(for (;;) got += stream.reader->read(got, buffer), std::runtime_error);
    EXPECT_EQ(got, kBig / 2) << "what had arrived is passed on";
    stream.reader.reset();
    // It goes on from there.
    breakAfter = UINT64_MAX;
    const auto rest = open(via(sent.token), {{field::range, "bytes=" + std::to_string(got) + "-"}});
    EXPECT_EQ(rest.code, status::partial_content);
    EXPECT_EQ(rest.body.size(), kBig - got);
    waitFor([&] { return front::running(homeRow.id) == 0 && home::running() == 0; }, "nothing is left over");
}

// Invariant 6: what is here of a download doesn't grow with it, nor with a visitor who takes their time.
TEST_F(ProxyMirrorTest, ASlowVisitorIsWaitedForAndNothingPilesUp) {
    const auto sent = sendBig();
    auto stream = streamOf(ask(via(sent.token)));
    std::vector<uint8_t> buffer(1000);
    uint64_t got = stream.reader->read(0, buffer);
    std::this_thread::sleep_for(100ms);
    EXPECT_LE(pulled, front::kBufferBytes);
    while (got < kBig) {
        got += stream.reader->read(got, buffer);
        ASSERT_LE(pulled, got + 2 * front::kBufferBytes);
    }
    EXPECT_EQ(got, kBig);
}

// Home can vanish without closing anything: once the link is down (there is none here), silence isn't waited out.
TEST_F(ProxyMirrorTest, SilenceFromAHomeThatIsGoneEndsIt) {
    const auto sent = sendBig();
    front::setPatienceForTesting(300ms);
    stalls = true;
    auto stream = streamOf(ask(via(sent.token)));
    std::vector<uint8_t> buffer(64 * 1024);
    uint64_t got = 0;
    EXPECT_THROW(for (;;) got += stream.reader->read(got, buffer), std::runtime_error);
    EXPECT_LT(got, kBig);
    stalls = false;
    stream.reader.reset();
    waitFor([&] { return front::running(homeRow.id) == 0 && home::running() == 0; }, "nothing is left over");
}

// A connection that comes for a visitor who was never answered: it ends, and holds nothing.
TEST_F(ProxyMirrorTest, BytesWithoutAnAnswerGoNowhere) {
    const auto sent = sendThroughFront({"+/films"});
    std::thread connection;
    std::atomic<bool> sending{false}, ended{false};
    front::setRequestForTesting([&](const uint32_t, const std::string&, const json& payload, std::chrono::milliseconds) {
        connection = std::thread([&, target = lane::target(payload["request"].get<std::string>())] {
            (void)front::receive(put(target), homeCaller, 1000, [&](const std::span<char> out) {
                sending = true;
                return std::min<std::size_t>(out.size(), 10);
            });
            ended = true;
        });
        waitFor([&] { return sending.load(); }, "it is taken in");
        return std::optional<front::Reply>{};
    });
    EXPECT_EQ(open(via(sent.token)).code, status::service_unavailable);
    waitFor([&] { return ended.load(); }, "nobody waits for it any more");
    connection.join();
    EXPECT_EQ(front::running(homeRow.id), 0u);
}

TEST_F(ProxyMirrorTest, SwitchingOffAndLeavingEndItOnBothSides) {
    const auto sent = sendBig();
    const auto gone = [&](const char* how) {
        waitFor([&] { return front::running(homeRow.id) == 0 && home::running() == 0; }, how);
    };
    std::vector<uint8_t> buffer(64 * 1024);
    {
        auto stream = streamOf(ask(via(sent.token)));
        (void)stream.reader->read(0, buffer);
        EXPECT_EQ(front::running(homeRow.id), 1u);
        EXPECT_EQ(home::running(), 1u);
    }
    gone("the visitor left");
    const auto ends = [&](const char* how, const std::function<void()>& off, const std::function<void()>& on) {
        auto stream = streamOf(ask(via(sent.token)));
        auto got = stream.reader->read(0, buffer);
        off();
        EXPECT_THROW(for (;;) got += stream.reader->read(got, buffer), std::runtime_error) << how;
        EXPECT_LT(got, kBig) << how;
        stream.reader.reset();
        gone(how);
        on();
    };
    const auto set = [&](const peer::Record& row, const peer::ProxySwitches& changes) { (void)ops::peers::setProxy(superUser, row.node_id, changes); };
    withPublicAddresses({kAddress});
    ends("front switched off", [&] { set(homeRow, {.serve = false}); }, [&] { set(homeRow, {.serve = true}); });
    ends("home switched off", [&] { set(frontRow, {.allow = false}); }, [&] { set(frontRow, {.allow = true}); });
    ends("every link closed there", [&] { front::cancelAll(); }, [] {});
    ends("every link closed at home", [&] { home::cancelAll(); }, [] {});
    ends("its sender may not send that way any more", [&] { giveRole(sender, "power_user"); std::this_thread::sleep_for(1100ms); },
         [&] { giveRole(sender, kThrough); });
    const auto account = [&](const bool active) { sender = ops::users::update(superUser, {.id = sender->id, .is_active = active}); };
    ends("its sender's account is switched off", [&] { account(false); std::this_thread::sleep_for(3100ms); }, [&] { account(true); });
    ends("paused", [&] { packages::setPaused(sender, sent.id, true); std::this_thread::sleep_for(1100ms); }, [&] { packages::setPaused(sender, sent.id, false); });
    ends("moved to another server", [&] {
        (void)packages::update(sender, sent.id, {.place = share::through::Place{}});
        std::this_thread::sleep_for(1100ms);
    }, [] {});
}

TEST_F(ProxyMirrorTest, ItSaysWhenHomeIsAwayOrBusy) {
    const auto sent = sendBig();
    const auto later = [&](const std::string& token) {
        return std::visit([](const auto& res) {
            EXPECT_EQ(res.result(), status::service_unavailable);
            EXPECT_EQ(res[field::retry_after], "30");
            EXPECT_EQ(res[field::content_type], "text/plain; charset=utf-8");
            if constexpr (requires { std::string(res.body()); }) return std::string(res.body());
            return std::string();
        }, ask(token));
    };
    away = true;
    EXPECT_NE(later(via(sent.token)).find("another server"), std::string::npos);
    EXPECT_EQ(refusalOf("open", {{"token", sent.token}}), "proxy_away");
    away = false;

    // One visitor's downloads, counted while they run.
    std::vector<model::preview::StreamResponse> running;
    for (unsigned i = 0; i < front::kPerVisitor; ++i) running.push_back(streamOf(ask(via(sent.token))));
    EXPECT_NE(later(via(sent.token)).find("Too many"), std::string::npos);
    const Headers another{{field::range, "bytes=0-"}};
    request req{verb::get, "/download/package?t=" + via(sent.token), 11};
    req.set("X-Real-IP", "198.51.100.9");
    running.push_back(streamOf(Router::route(std::move(req))));
    running.erase(running.begin());
    EXPECT_EQ(open(via(sent.token)).body.size(), kBig);
}

TEST_F(ProxyMirrorTest, WhoMayBeChosenAndWhatTheLinkLooksLike) {
    const auto session = sessionOf(sender);
    const auto offered = Links::throughOptions({{"vault_id", engine->vault->id}}, session);
    EXPECT_EQ(problemsOf("share.through.options", offered), "");
    EXPECT_EQ(offered["servers"][0]["node_id"], nullptr);
    EXPECT_EQ(offered["servers"][0]["addresses"], json::array());
    EXPECT_EQ(optionOf(offered), (json{{"node_id", frontRow.node_id}, {"peer", frontRow.id}, {"name", "front"}, {"addresses", {kAddress, kSecond}},
                                       {"problem", nullptr}, {"message", nullptr}, {"fix", nullptr}}));
    EXPECT_EQ(problemsOf("package.options", Commands::options({}, session)), "");

    const json through{{"node_id", frontRow.node_id}};
    const auto made = Commands::create({{"vault_id", engine->vault->id}, {"name", "x"}, {"draft", false}, {"through", through},
                                        {"picks", json::array({{{"entry_id", idOf("/films")}, {"include", true}}})}}, session);
    EXPECT_EQ(problemsOf("package.create", made), "");
    const std::string id = made["package"]["id"];
    const json standing{{"node_id", frontRow.node_id}, {"name", "front"}, {"address", kAddress}, {"problem", nullptr}, {"message", nullptr}};
    EXPECT_EQ(made["package"]["through"], standing);
    const auto token = packages::token(sender, id);
    const json link{{"origin", kAddress}, {"url_path", "/gift#" + token + "." + homeRow.node_id}};
    EXPECT_EQ(made["link"], link);
    // Followed the way the page at front does it: what is behind the # is all it has.
    const auto behind = made["link"]["url_path"].get<std::string>().substr(std::string("/gift#").size());
    const auto dot = behind.find('.');
    EXPECT_EQ(front::ask(behind.substr(dot + 1), "open", {{"token", behind.substr(0, dot)}}, {.address = "203.0.113.7", .user_agent = "x"})["status"], "ready");
    EXPECT_EQ(Commands::link({{"id", id}}, session), link);

    // Front stops: said, not hidden behind a link that leads nowhere. Other changes still go through.
    auto connection = protocols::ws::Session::peerForTesting(std::make_shared<peer::Principal>(frontCaller));
    ops::peers::proxyOfferReceived(connection, {{"serves", false}, {"allows", nullptr}});
    EXPECT_EQ(refusal([&] { (void)Commands::link({{"id", id}}, session); }), "proxy_unavailable");
    EXPECT_EQ(refusal([&] { (void)Commands::replaceLink({{"id", id}}, session); }), "proxy_unavailable");
    EXPECT_EQ(packages::token(sender, id), token) << "the link that is out there was not replaced";
    const auto renamed = Commands::update({{"id", id}, {"name", "y"}, {"through", through}}, session);
    EXPECT_EQ(renamed["link"], nullptr);
    EXPECT_EQ(renamed["package"]["through"]["problem"], "declined");
    EXPECT_EQ(renamed["package"]["through"]["name"], "front");
    EXPECT_EQ(refusal([&] { (void)send({"+/films"}, {.place = atFront()}); }), "proxy_unavailable");
    // Back to this server's own address: another link, and the one that is out opens nowhere.
    const auto own = Commands::update({{"id", id}, {"through", json::object()}}, session);
    const auto fresh = packages::token(sender, id);
    EXPECT_NE(fresh, token);
    EXPECT_EQ(own["link"], (json{{"origin", nullptr}, {"url_path", "/gift#" + fresh}}));
    EXPECT_EQ(codeOf(token), status::not_found);
    EXPECT_EQ(codeOf(fresh), status::ok);
    ops::peers::proxyOfferReceived(connection, {{"serves", true}, {"allows", nullptr}, {"addresses", {"https://NEW.example.com/", kAddress}}});
    EXPECT_EQ(Commands::update({{"id", id}, {"through", through}}, session)["link"]["origin"], "https://new.example.com");
    for (const auto& bad : {json{{"serves", 1}}, json{{"serves", true}, {"addresses", {"http://x"}}}, json{{"serves", true}, {"addresses", {5}}},
                            json{{"serves", true}, {"addresses", "https://x"}}, json{{"serves", true}, {"addresses", std::vector<std::string>(17, kAddress)}}})
        EXPECT_EQ(refusal([&] { ops::peers::proxyOfferReceived(connection, bad); }), "invalid") << bad;

    // Linked again, it is the same server: the package goes on being its.
    const auto out = Commands::link({{"id", id}}, session);
    (void)Peers::revoke(frontRow.id);
    EXPECT_EQ(Commands::get({{"id", id}}, session)["package"]["through"]["problem"], "unlinked");
    auto again = db::query::peer::NewPeer{.node_id = frontRow.node_id, .name = "front again", .spki_sha256 = std::string(64, '9')};
    again.wrap_public_key.fill(3);
    const auto row = Peers::insert(again);
    EXPECT_FALSE(row.proxy.allowed()) << "a new link starts with both switches off";
    Peers::setProxy(row.id, {.allow = true});
    (void)Peers::setProxyOffer(row.id, true, std::nullopt, {"https://new.example.com"});
    EXPECT_EQ(Commands::link({{"id", id}}, session), out);
}

// Every reason a server can't be picked, in the menu and on the links that have it. Another server's name is only for those who
// could do something about it.
TEST_F(ProxyMirrorTest, TheMenuSaysWhyAServerCantBeUsed) {
    const auto sent = sendThroughFront({"+/films"});
    const auto expect = [&](const std::string& problem, const std::string& fix, const char* how) {
        const auto forAdmin = Links::throughOptions({{"vault_id", engine->vault->id}}, sessionOf(superUser));
        EXPECT_EQ(problemsOf("share.through.options", forAdmin), "") << how;
        const auto option = optionOf(forAdmin);
        EXPECT_EQ(option["problem"], problem.empty() ? json(nullptr) : json(problem)) << how;
        EXPECT_EQ(option["message"].is_null(), problem.empty()) << how;
        EXPECT_EQ(option["fix"], fix.empty() ? json(nullptr) : json(fix)) << how;
        EXPECT_EQ(Commands::get({{"id", sent.id}}, sessionOf(sender))["package"]["through"]["problem"], option["problem"]) << how;
        return optionOf(Links::throughOptions({{"vault_id", engine->vault->id}}, sessionOf(sender)));
    };
    expect("", "", "all is well");
    reach = share::through::Reach::Away;
    expect("away", "", "it isn't connected");
    EXPECT_EQ(refusal([&] { (void)sendThroughFront({"+/films"}); }), "") << "which it will be again";
    reach = share::through::Reach::Outdated;
    expect("update", "", "an older version there");
    EXPECT_EQ(refusal([&] { (void)sendThroughFront({"+/films"}); }), "proxy_unavailable");
    reach = share::through::Reach::Ready;
    Peers::setProxy(frontRow.id, {.allow = false});
    EXPECT_EQ(expect("off", "allow", "not allowed here"), nullptr) << "nobody else is told about it";
    Peers::setProxy(frontRow.id, {.allow = true});
    (void)Peers::setProxyOffer(frontRow.id, std::nullopt, std::nullopt, {});
    EXPECT_EQ(expect("asked", "", "nobody has answered there")["problem"], "asked");
    (void)Peers::setProxyOffer(frontRow.id, false, std::nullopt, {});
    expect("declined", "", "declined there");
    (void)Peers::setProxyOffer(frontRow.id, true, std::nullopt, {});
    expect("no_address", "", "it has no address");
    (void)Peers::setProxyOffer(frontRow.id, true, std::nullopt, {kAddress});
    giveRole(sender, "power_user");
    const auto denied = optionOf(Links::throughOptions({{"vault_id", engine->vault->id}}, sessionOf(sender)));
    EXPECT_EQ(denied["problem"], "denied");
    EXPECT_EQ(denied["fix"], nullptr);
    giveRole(sender, kThrough);
    // An admin without an address of their own is shown where to add one.
    const auto servers = [&](const UserPtr& user) { return Links::throughOptions(json::object(), sessionOf(user))["servers"]; };
    withPublicAddresses({});
    EXPECT_EQ(servers(superUser)[0]["fix"], "add_address");
    withPublicAddresses({kAddress});
    EXPECT_EQ(servers(superUser)[0]["fix"], nullptr);
    EXPECT_EQ(servers(sender)[0]["addresses"], (json{kAddress}));
}

// One server, two addresses: a link has one of them, moving it is a new link, and an address that is gone is said on it.
TEST_F(ProxyMirrorTest, ALinkHasOneOfTheAddressesOfItsServer) {
    const auto session = sessionOf(sender);
    const auto sent = sendThroughFront({"+/films"}, {.name = "For Oma"});
    const json at{{"id", sent.id}};
    EXPECT_EQ(Commands::link(at, session)["origin"], kAddress) << "none picked: the first";
    const auto moved = Commands::update({{"id", sent.id}, {"through", {{"node_id", frontRow.node_id}, {"address", kSecond}}}}, session);
    EXPECT_EQ(moved["link"]["origin"], kSecond);
    EXPECT_EQ(moved["package"]["through"]["address"], kSecond);
    const auto token = packages::token(sender, sent.id);
    EXPECT_NE(token, sent.token);
    EXPECT_EQ(open(via(sent.token)).code, status::not_found) << "the old address has stopped working";
    EXPECT_EQ(open(via(token)).code, status::ok);
    // The same again changes nothing, and neither does another change.
    (void)Commands::update({{"id", sent.id}, {"message", "soon"}, {"through", {{"node_id", frontRow.node_id}, {"address", kSecond}}}}, session);
    (void)Commands::update({{"id", sent.id}, {"through", {{"node_id", frontRow.node_id}}}}, session);
    EXPECT_EQ(packages::token(sender, sent.id), token);
    EXPECT_EQ(refusal([&] { (void)Commands::update({{"id", sent.id}, {"through", {{"node_id", frontRow.node_id}, {"address", "https://other.example.com"}}}}, session); }), "invalid");
    EXPECT_EQ(refusal([&] { (void)Commands::update({{"id", sent.id}, {"through", {{"address", kSecond}}}}, session); }), "invalid") << "that is front's, not this one's";

    (void)Peers::setProxyOffer(frontRow.id, true, std::nullopt, {kAddress});
    const auto gone = Commands::get(at, session)["package"]["through"];
    EXPECT_EQ(gone["problem"], "address_gone");
    EXPECT_EQ(gone["address"], kSecond);
    EXPECT_EQ(Commands::link(at, session)["origin"], kSecond) << "it is what was sent";

    // This server's own ones the same way.
    withPublicAddresses({"https://a.example.com", "https://b.example.com"});
    const auto own = send({"+/films"});
    EXPECT_EQ(Commands::link({{"id", own.id}}, session)["origin"], "https://a.example.com");
    EXPECT_EQ(Commands::update({{"id", own.id}, {"through", {{"address", "https://b.example.com"}}}}, session)["link"]["origin"], "https://b.example.com");
    withPublicAddresses({"https://a.example.com"});
    EXPECT_EQ(Commands::get({{"id", own.id}}, session)["package"]["through"]["problem"], "address_gone");
    // A draft hasn't been sent, so its link needn't be another one.
    const auto draft = packages::create(sender, engine->vault->id, {.name = "x", .picks = picks({"+/films"}), .draft = true});
    const auto before = packages::token(sender, draft->link->id);
    (void)packages::update(sender, draft->link->id, {.place = atFront()});
    EXPECT_EQ(packages::token(sender, draft->link->id), before);
}

// The files pass front decrypted, so sending them that way takes a permission of its own, beside the one to share by link.
TEST_F(ProxyMirrorTest, ItTakesTheRightToSendThroughAServer) {
    // Whether the console offers it for this vault (the earlier tests' are in the list too).
    const auto id = engine->vault->id;
    const auto offered = [&](const UserPtr& user) {
        return optionOf(Links::throughOptions({{"vault_id", id}}, sessionOf(user)))["problem"].is_null();
    };
    const auto through = [&](const bool draft) {
        return refusal([&] {
            (void)packages::create(sender, id, {.name = "x", .picks = picks({"+/films/a.mkv"}), .place = atFront(), .draft = draft});
        });
    };
    EXPECT_TRUE(offered(sender));
    EXPECT_FALSE(offered(other));

    // No built-in role has it, whatever else it shares, and half of it is not enough.
    for (const std::string role : {"power_user", "manager", "editor", "contributor"}) {
        giveRole(sender, role);
        EXPECT_FALSE(offered(sender)) << role;
        EXPECT_EQ(through(true), "proxy_denied") << role;
    }
    for (const auto* half : {kFilesRight, kFoldersRight}) {
        const auto name = vh::test::uniqueTag('r');
        (void)ops::roles::createVaultRole(superUser, {.name = name, .from = ops::roles::Ref("power_user"), .permissions = {.changes = {{half, true}}}});
        giveRole(sender, name);
        EXPECT_FALSE(offered(sender)) << half;
        EXPECT_EQ(through(false), "proxy_denied") << half;
    }
    // Neither does it stand in for the right to share.
    const auto alone = vh::test::uniqueTag('r');
    (void)ops::roles::createVaultRole(superUser, {.name = alone, .from = ops::roles::Ref("reader"),
                                                  .permissions = {.changes = {{kFilesRight, true}, {kFoldersRight, true}}}});
    giveRole(sender, alone);
    EXPECT_EQ(through(false), "denied");
    // An ordinary gift is as it was.
    giveRole(sender, "power_user");
    EXPECT_EQ(codeOf(send({"+/films"}).token), status::ok);
    // Admins have it as every other right over anybody's vault.
    const auto admin = ops::users::create(superUser, {.name = vh::test::uniqueTag('a'), .role = "admin", .password = std::string("Package-Test-Pass-123")}).user;
    for (const auto& user : {superUser, vh::identities::manager().user(admin->id)}) EXPECT_TRUE(offered(user)) << user->name();
}

TEST_F(ProxyMirrorTest, WhoeverLosesTheRightLosesTheLinksThroughTheServer) {
    const auto session = [&] { return sessionOf(sender); };
    const auto stands = [&](const std::string& id) {
        const auto one = Commands::get({{"id", id}}, session()), all = Commands::list({}, session());
        for (const auto& listed : all["packages"])
            if (listed["id"] == id) { EXPECT_EQ(listed["through"], one["package"]["through"]); }
        return one["package"]["through"]["problem"] == "denied";
    };
    const auto sent = sendThroughFront({"+/films"}, {.name = "For Oma"});
    const auto moved = sendThroughFront({"+/films"});
    const json at{{"id", sent.id}};
    EXPECT_FALSE(stands(sent.id));
    EXPECT_EQ(open(via(sent.token)).code, status::ok);

    giveRole(sender, "power_user");
    const auto before = connections.load();
    EXPECT_EQ(refusalOf("open", {{"token", sent.token}}), "package_unavailable");
    EXPECT_EQ(refusalOf("code", {{"token", sent.token}, {"email", "oma@example.com"}}), "package_unavailable");
    EXPECT_EQ(open(via(sent.token)).code, status::not_found);
    EXPECT_EQ(connections, before);
    EXPECT_EQ(codeOf(sent.token), status::ok) << "at home's own address nothing passes another server";

    // Its sender is told, gets no link that leads nowhere, and can neither send it that way again nor to anybody else.
    EXPECT_TRUE(stands(sent.id));
    EXPECT_EQ(problemsOf("package.get", Commands::get(at, session())), "");
    EXPECT_EQ(refusal([&] { (void)Commands::link(at, session()); }), "proxy_denied");
    EXPECT_EQ(refusal([&] { (void)Commands::replaceLink(at, session()); }), "proxy_denied");
    EXPECT_EQ(refusal([&] { (void)packages::update(sender, sent.id, {.picks = picks({"+/other"})}); }), "proxy_denied");
    EXPECT_EQ(refusal([&] { (void)packages::update(sender, sent.id, {.emails = std::vector<std::string>{"a@example.com"}}); }),
              "share_email_unavailable");
    packages::setPaused(sender, sent.id, true);
    EXPECT_EQ(refusal([&] { packages::setPaused(sender, sent.id, false); }), "proxy_denied");
    // Its words can still be changed, which reaches nobody new.
    EXPECT_EQ(Commands::update({{"id", sent.id}, {"message", "soon"}}, session())["link"], nullptr);

    // Moved to this server it works again; going back there takes the right.
    const auto own = Commands::update({{"id", moved.id}, {"through", json::object()}}, session());
    const auto fresh = packages::token(sender, moved.id);
    EXPECT_EQ(own["link"], (json{{"origin", nullptr}, {"url_path", "/gift#" + fresh}}));
    EXPECT_EQ(own["package"]["through"]["problem"], nullptr);
    EXPECT_EQ(codeOf(fresh), status::ok);
    EXPECT_EQ(refusal([&] { (void)packages::update(sender, moved.id, {.place = atFront()}); }), "proxy_denied");

    // Somebody who manages sharing in the vault sees it too, and an account that is gone sends nothing.
    giveRole(sender, kThrough);
    packages::setPaused(sender, sent.id, false);
    EXPECT_FALSE(stands(sent.id));
    EXPECT_EQ(open(via(sent.token)).code, status::ok);
    (void)ops::roles::unassignVaultRole(superUser, subject(sender));
    EXPECT_EQ(open(via(sent.token)).code, status::not_found);
    const auto all = Commands::list({}, sessionOf(superUser));
    for (const auto& listed : all["packages"])
        if (listed["id"] == sent.id) { EXPECT_EQ(listed["through"]["problem"], "denied"); }
}

TEST_F(ProxyMirrorTest, OnlyASuperAdminSwitchesItOn) {
    withPublicAddresses({});
    EXPECT_THROW((void)ops::peers::setProxy(sender, frontRow.node_id, {.allow = true}), ops::Denied);
    Peers::setProxy(homeRow.id, {.serve = false});
    EXPECT_EQ(refusal([&] { (void)ops::peers::setProxy(superUser, homeRow.node_id, {.serve = true}); }), "proxy_no_address");
    withPublicAddresses({kAddress});
    const auto set = ops::peers::setProxy(superUser, homeRow.node_id, {.serve = true});
    EXPECT_EQ(json(set)["proxy_mirror"], (json{{"serve", true}, {"allow", false}, {"peer_serves", nullptr}, {"peer_allows", nullptr},
                                               {"addresses", json::array()}, {"asks", json::array()}, {"speed", nullptr}}));
    // Left out: as it was.
    EXPECT_TRUE(ops::peers::setProxy(superUser, homeRow.node_id, {.allow = true}).proxy.serving());
    auto lowTrust = db::query::peer::NewPeer{.node_id = "api-" + vh::test::uniqueTag('a'), .name = "prices", .spki_sha256 = std::string(64, '8')};
    lowTrust.api_only = true;
    const auto prices = Peers::insert(lowTrust);
    EXPECT_THROW((void)ops::peers::setProxy(superUser, prices.node_id, {.allow = true}), ops::Denied);
}

// Switching it on at one end asks the other one, which answers once. A no stays one until it is asked anew.
TEST_F(ProxyMirrorTest, OneEndAsksAndTheOtherAnswers) {
    const auto row = link("asks", "asks-" + vh::test::uniqueTag('n'));
    const auto connection = protocols::ws::Session::peerForTesting(std::make_shared<peer::Principal>(principalOf(row)));
    const auto says = [&](const json& serves, const json& allows) {
        ops::peers::proxyOfferReceived(connection, {{"serves", serves}, {"allows", allows}, {"addresses", serves == true ? json{kAddress} : json::array()}});
        return json(*Peers::byId(row.id))["proxy_mirror"]["asks"];
    };
    const auto set = [&](const peer::ProxySwitches& switches) { return json(ops::peers::setProxy(superUser, row.node_id, switches))["proxy_mirror"]["asks"]; };
    EXPECT_EQ(says(nullptr, nullptr), json::array());
    EXPECT_EQ(says(true, nullptr), json{"allow"}) << "it would hand out this server's links";
    EXPECT_EQ(says(true, true), (json{"allow", "serve"})) << "and wants its own handed out here";
    EXPECT_EQ(set({.allow = false}), json{"serve"});
    withPublicAddresses({kAddress});
    EXPECT_EQ(set({.serve = true}), json::array());
    EXPECT_EQ(says(true, true), json::array()) << "said again on every new link, and answered already";
    EXPECT_EQ(says(false, true), json::array());
    EXPECT_EQ(says(true, true), json{"allow"}) << "asked anew";
    EXPECT_EQ(set({.allow = true}), json::array());
    const auto now = Peers::byId(row.id)->proxy;
    EXPECT_TRUE(now.serving() && now.allowed());
    EXPECT_EQ(now.addresses, std::vector<std::string>{kAddress});
    EXPECT_EQ(says(nullptr, nullptr), json::array());
    EXPECT_TRUE(Peers::byId(row.id)->proxy.addresses.empty());
}

// ---- share links that are just a download (#670, design/sharing/links.md): the same way, the same rules

class ProxyMirrorLinksTest : public ProxyMirrorTest {
protected:
    void SetUp() override {
        ProxyMirrorTest::SetUp();
        if (IsSkipped()) return;
        withPublicAddresses({kOwn});
    }

    static constexpr const char* kOwn = "https://home.example.com";

    [[nodiscard]] json payload(const std::string& path, const json& more = json::object()) const {
        const auto entry = db::query::fs::Entry::getFSEntryByPath(engine->vault->id, path);
        const bool folder = !std::dynamic_pointer_cast<fs::model::File>(entry);
        json out{{"vault_id", engine->vault->id}, {"root_entry_id", entry->id}, {"root_path", path},
                 {"target_type", folder ? "directory" : "file"}, {"link_type", "download"}, {"access_mode", "public"},
                 {"allowed_ops", folder ? json{"metadata", "list", "download"} : json{"metadata", "download"}},
                 {"public_role_assignment", {{"vault_role_name", "share_download_only"}}}, {"through", {{"node_id", frontRow.node_id}}}};
        out.update(more);
        return out;
    }
    [[nodiscard]] json make(const std::string& path, const json& more = json::object()) const {
        const auto made = Links::create(payload(path, more), sessionOf(sender));
        EXPECT_EQ(problemsOf("share.link.create", made), "");
        return made;
    }
    // Asks an address the way a browser would, at the server that has it: this process is both.
    [[nodiscard]] static model::preview::Response get(const std::string& target, const Headers& headers = {}, const verb method = verb::get) {
        request req{method, target, 11};
        for (const auto& [name, value] : headers) req.set(name, value);
        return Router::route(std::move(req));
    }
    [[nodiscard]] static std::pair<status, std::string> download(const std::string& target, const Headers& headers = {}) {
        auto response = get(target, headers);
        const auto code = std::visit([](const auto& res) { return res.result(); }, response);
        std::string body;
        if (auto* stream = std::get_if<model::preview::StreamResponse>(&response); stream && stream->reader) {
            body.resize(stream->length);
            std::size_t done = 0;
            while (done < body.size()) {
                const auto n = stream->reader->read(stream->offset + done, std::span(reinterpret_cast<uint8_t*>(body.data()), body.size()).subspan(done));
                if (n == 0) break;
                done += n;
            }
            body.resize(done);
            using enum model::preview::StreamEnd::Why;
            if (stream->onFinish) stream->onFinish({.sent = done, .why = done == stream->length ? Sent : Left});
        }
        return {code, body};
    }
    [[nodiscard]] static std::string location(const std::string& target) {
        return std::visit([](const auto& res) { return std::string(res[field::location]); }, get(target));
    }

    // A visitor of front with the share page open: `socket` is what their cookie leads to.
    struct Browser {
        std::shared_ptr<protocols::ws::Session> socket;
        json last{};
        std::string token{};
    };
    [[nodiscard]] Browser browser(const std::string& token, const std::string& address = "203.0.113.7") const {
        Browser out{.socket = sessionOf(nullptr), .token = token};
        out.socket->ipAddress = address;
        return out;
    }
    [[nodiscard]] json enter(const Browser& visitor, const std::string& step, json payload) const {
        payload["public_token"] = visitor.token;
        const auto answer = front::enter(homeRow.node_id, step, payload, visitor.socket);
        const auto command = step == "open" ? "share.session.open" : step == "code" ? "share.email.challenge.start" : "share.email.challenge.confirm";
        EXPECT_EQ(problemsOf(command, answer), "");
        return answer;
    }
    [[nodiscard]] Browser opened(const std::string& token) const {
        auto out = browser(token);
        out.last = enter(out, "open", json::object());
        EXPECT_EQ(out.last["status"], "ready");
        Router::setPreviewSessionResolverForTesting([socket = out.socket](const request&) { return socket; });
        return out;
    }
    [[nodiscard]] static json list(const Browser& visitor, const std::string& path, const std::string& command = "fs.list") {
        const auto through = visitor.socket->through();
        if (!through) throw std::runtime_error("not in");
        return front::list(*through, command, path, {.address = "203.0.113.7", .user_agent = "package-test"});
    }
    [[nodiscard]] static std::set<std::string> namesIn(const json& listing) {
        std::set<std::string> out;
        for (const auto& file : listing["files"]) out.insert(file["name"]);
        return out;
    }
    [[nodiscard]] static json browse(const json& more = json::object()) {
        json out{{"link_type", "access"}, {"public_role_assignment", {{"vault_role_name", "share_browse_download"}}}};
        out.update(more);
        return out;
    }
    void TearDown() override {
        Router::resetPreviewSessionResolverForTesting();
        runtime::Deps::releaseSessions();
        ProxyMirrorTest::TearDown();
    }
};

TEST_F(ProxyMirrorLinksTest, ADownloadOpensAtTheLinkedServer) {
    const auto made = make("/films/a.mkv");
    const std::string token = made["public_token"];
    EXPECT_EQ(made["origin"], kAddress);
    EXPECT_EQ(made["url_path"], "/download/link?t=" + token + "&via=" + homeRow.node_id);
    EXPECT_EQ(made["share"]["through"], (json{{"node_id", frontRow.node_id}, {"name", "front"}, {"address", kAddress}, {"problem", nullptr}, {"message", nullptr}}));

    EXPECT_EQ(download(made["url_path"]), (std::pair{status::ok, std::string("first film")}));
    EXPECT_EQ(download(made["url_path"], {{field::range, "bytes=6-"}}), (std::pair{status::partial_content, std::string("film")}));
    EXPECT_EQ(connections, 2);
    // It counts here, where the link is.
    const std::string id = made["share"]["id"];
    waitFor([&] { return sql("SELECT download_count::text FROM share_link WHERE id::text = $1", id) != "0"; }, "the download is counted");

    // A folder is its ZIP.
    const auto folder = make("/films");
    const auto [code, zip] = download(folder["url_path"]);
    EXPECT_EQ(code, status::ok);
    EXPECT_TRUE(zip.starts_with("PK"));

    // It is this server's link as well, and the other one's only while it is given to it.
    EXPECT_EQ(download("/download/link?t=" + token).first, status::ok);
    // Moving it is a new link, which the answer has; the old one opens nowhere.
    const auto second = Links::update({{"id", id}, {"through", {{"node_id", frontRow.node_id}, {"address", kSecond}}}}, sessionOf(sender));
    EXPECT_EQ(problemsOf("share.link.update", second), "");
    EXPECT_EQ(second["origin"], kSecond);
    EXPECT_EQ(download(made["url_path"]).first, status::not_found);
    EXPECT_EQ(download(second["url_path"]).first, status::ok);
    const auto same = Links::update({{"id", id}, {"name", "x"}, {"through", {{"node_id", frontRow.node_id}, {"address", kSecond}}}}, sessionOf(sender));
    EXPECT_EQ(problemsOf("share.link.update", same), "");
    EXPECT_FALSE(same.contains("public_token"));
    const auto back = Links::update({{"id", id}, {"through", json::object()}}, sessionOf(sender));
    EXPECT_EQ(back["share"]["through"]["node_id"], nullptr);
    EXPECT_EQ(back["origin"], kOwn);
    EXPECT_EQ(download(second["url_path"]).first, status::not_found);
    EXPECT_EQ(download(back["url_path"]).first, status::ok);
    const auto turned = Links::rotateToken({{"id", id}}, sessionOf(sender));
    EXPECT_EQ(problemsOf("share.link.rotate_token", turned), "");
    EXPECT_EQ(turned["origin"], kOwn);
    EXPECT_EQ(turned["url_path"], "/download/link?t=" + turned["public_token"].get<std::string>());
}

// What had been on its way over both servers when the line broke went out, and nobody has it. That isn't another download.
TEST_F(ProxyMirrorLinksTest, WhatBreaksOffThereGoesOnAndIsOneDownload) {
    using share::Transfer;
    std::string text(kBig, '\0');
    for (std::size_t i = 0; i < text.size(); ++i) text[i] = static_cast<char>('a' + (i * 7 + i / 4096) % 26);
    write("/big.bin", text);
    const auto made = make("/big.bin", {{"max_downloads", 1}});
    const std::string id = made["share"]["id"], url = made["url_path"];
    const auto tracker = share::transfers::Tracker::instance();
    // Asks from `first` on, takes `most` and is gone; much later than anybody else did. Empty: refused.
    const auto take = [&](const char* address, const std::size_t first, const std::size_t most) {
        protocols::http::access::clearCachesForTesting();
        request req{verb::get, url, 11};
        req.set("X-Real-IP", address);
        if (first > 0) req.set(field::range, "bytes=" + std::to_string(first) + "-");
        auto response = Router::route(std::move(req));
        std::string body;
        auto* stream = std::get_if<model::preview::StreamResponse>(&response);
        if (!stream || !stream->reader) return body;
        body.resize(std::min<std::size_t>(most, stream->length));
        for (std::size_t done = 0; done < body.size();)
            done += stream->reader->read(stream->offset + done, std::span(reinterpret_cast<uint8_t*>(body.data()), body.size()).subspan(done));
        using enum model::preview::StreamEnd::Why;
        if (stream->onFinish) stream->onFinish({.sent = body.size(), .why = body.size() == stream->length ? Sent : Left});
        return body;
    };
    const auto broken = [&] {
        Transfer t;
        waitFor([&] {
            tracker->tick(share::transfers::Tracker::Clock::now() + 31s);
            t = tracker->ofLink(id, 10).at(0);
            return t.state == Transfer::State::Interrupted;
        }, "home sees that it broke off");
        return t;
    };
    constexpr std::size_t kPart = kBig / 3;
    EXPECT_EQ(take("198.51.100.1", 0, kPart), text.substr(0, kPart));
    EXPECT_GE(broken().sent.size(), kPart);
    EXPECT_EQ(take("198.51.100.1", kPart, kPart), text.substr(kPart, kPart));
    EXPECT_GE(broken().sent.size(), 2 * kPart);
    EXPECT_EQ(take("203.0.113.9", 1, kBig), "");                                     // somebody else, from anywhere
    EXPECT_EQ(take("203.0.113.9", 2 * kPart, kBig), text.substr(2 * kPart));         // them, from another network
    waitFor([&] { return tracker->ofLink(id, 10).at(0).state == Transfer::State::Complete; }, "all of it is there");
    const auto all = tracker->ofLink(id, 10);
    EXPECT_EQ(all.size(), 1u);
    EXPECT_EQ(all.at(0).resumes, 2u);
    EXPECT_EQ(sql("SELECT download_count::text FROM share_link WHERE id::text = $1", id), "1");
}

TEST_F(ProxyMirrorLinksTest, ALinkForPeopleOpensOnThePageOfTheLinkedServer) {
    auto withEmail = config::Registry::get();
    withEmail.email.enabled = true;
    withEmail.email.provider = config::EmailProviderKind::Resend;
    config::Registry::set(withEmail);
    const auto outbox = std::make_shared<Outbox>();
    const auto manager = [&] { return std::make_shared<share::Manager>(share::ManagerOptions{.challenge_code_sender = outbox}); };
    using Sessions = protocols::ws::handler::share::Sessions;
    Sessions::setManagerFactoryForTesting(manager);
    Links::setManagerFactoryForTesting(manager);
    const auto made = make("/films/a.mkv", {{"access_mode", "email_validated"},
                                            {"recipient_role_assignments", {{{"email", "oma@example.com"}, {"role_assignment", {{"vault_role_name", "share_download_only"}}}}}}});
    Links::resetManagerFactoryForTesting();
    const std::string token = made["public_token"];
    EXPECT_EQ(made["url_path"], "/share#" + token + "." + homeRow.node_id);

    // Its download's address leads to the page, and the page says nothing before the address is confirmed.
    const auto direct = "/download/link?via=" + homeRow.node_id + "&t=";
    EXPECT_EQ(std::visit([](const auto& res) { return res.result(); }, get(direct + token)), status::see_other);
    EXPECT_EQ(location(direct + token), "/share#" + token + "." + homeRow.node_id);
    const auto oma = browser(token);
    Router::setPreviewSessionResolverForTesting([socket = oma.socket](const request&) { return socket; });
    const auto closed = enter(oma, "open", json::object());
    EXPECT_EQ(closed["status"], "email_required");
    EXPECT_EQ(closed["share"].value("root_path", ""), "/") << "nothing of it before the address is confirmed";
    EXPECT_FALSE(oma.socket->isShareMode());
    EXPECT_EQ(refusal([&] { (void)enter(oma, "code", {{"email", "eve@example.com"}}); }), "") << "it doesn't say who is on the list";
    EXPECT_TRUE(outbox->sent.empty());
    const auto challenge = enter(oma, "code", {{"email", "oma@example.com"}, {"session_token", closed["session_token"]}});
    ASSERT_EQ(outbox->sent.size(), 1u);
    json answer{{"session_token", challenge["session_token"]}, {"session_id", challenge["session_id"]},
                {"challenge_id", challenge["challenge_id"]}, {"code", "000000"}};
    if (outbox->sent[0].code == "000000") answer["code"] = "000001";
    EXPECT_EQ(refusal([&] { (void)enter(oma, "confirm", answer); }), "package_code_refused");
    EXPECT_FALSE(oma.socket->isShareMode());
    EXPECT_EQ(download("/download?share=1&path=/").first, status::unauthorized);
    answer["code"] = outbox->sent[0].code;
    EXPECT_EQ(enter(oma, "confirm", answer), (json{{"status", "ready"}, {"verified", true}, {"session_id", challenge["session_id"]}}));
    EXPECT_TRUE(oma.socket->isShareMode());
    const std::string session = challenge["session_token"], file = "/download/link?via=" + homeRow.node_id + "&t=" + session;
    EXPECT_EQ(download(file, {{field::range, "bytes=6-"}}).second, "film");
    // The record is here, where the vault is: who it was, and that it wasn't all of it.
    const std::string id = made["share"]["id"];
    const auto record = [&](const share::Transfer::State wanted) {
        std::vector<share::Transfer> all;
        waitFor([&] {
            all = share::transfers::Tracker::instance()->ofLink(id, 10);
            return !all.empty() && all.front().sent.size() == (wanted == share::Transfer::State::Complete ? 10u : 4u);
        }, "home has what was sent");
        EXPECT_EQ(all.size(), 1u);
        return all.empty() ? share::Transfer{} : all.front();
    };
    const auto part = record(share::Transfer::State::Running);
    EXPECT_EQ(part.email, "oma@example.com");
    EXPECT_EQ(part.name, "a.mkv");
    EXPECT_NE(part.state, share::Transfer::State::Complete);
    EXPECT_EQ(download(file).second, "first film");
    EXPECT_EQ(record(share::Transfer::State::Complete).state, share::Transfer::State::Complete);
    EXPECT_EQ(enter(browser(token), "open", {{"session_token", session}})["status"], "ready") << "in the same browser, another day";

    // Taken back from that server, nobody's confirmed address opens it there. The answer says who the new link is for, as the
    // list does.
    const auto back = Links::update({{"id", id}, {"through", json::object()}}, sessionOf(sender));
    const auto listed = Links::get({{"id", id}}, sessionOf(sender))["share"];
    ASSERT_TRUE(back["share"].contains("recipients")) << back["share"].dump();
    EXPECT_EQ(back["share"]["recipients"], listed["recipients"]);
    EXPECT_NE(back["share"].dump().find("oma@example.com"), std::string::npos);
    EXPECT_EQ(download(file).first, status::not_found);
    EXPECT_EQ(refusal([&] { (void)enter(browser(token), "open", {{"session_token", session}}); }), "package_unavailable");
    Sessions::resetManagerFactoryForTesting();
}

// What the share page of front shows of a folder at home, and what comes with it.
TEST_F(ProxyMirrorLinksTest, AFolderIsBrowsedThroughTheLinkedServer) {
    const auto made = make("/films", browse());
    EXPECT_EQ(made["url_path"], "/share#" + made["public_token"].get<std::string>() + "." + homeRow.node_id);
    const auto visitor = opened(made["public_token"]);
    EXPECT_EQ(visitor.last["share"]["link_type"], "access");
    EXPECT_EQ(visitor.last["share"]["id"], made["share"]["id"]);
    EXPECT_FALSE(visitor.last["share"].contains("vault_id"));

    const auto top = list(visitor, "/");
    EXPECT_EQ(namesIn(top), (std::set<std::string>{"a.mkv", "extras"}));
    EXPECT_EQ(namesIn(list(visitor, "/extras")), (std::set<std::string>{"b.mkv"}));
    EXPECT_EQ(top.dump().find("private"), std::string::npos);
    EXPECT_EQ(list(visitor, "/a.mkv", "fs.metadata")["entry"]["name"], "a.mkv");
    EXPECT_EQ(refusal([&] { (void)list(visitor, "/none"); }), "not_found");
    for (const std::string outside : {"/../private.txt", "../other/notes.txt", "/extras/../../other/notes.txt"}) {
        EXPECT_NE(refusal([&] { (void)list(visitor, outside, "fs.metadata"); }), "") << outside;
        EXPECT_NE(download("/download?share=1&path=" + outside).first, status::ok) << outside;
    }

    // The same bytes and the same header as at home, whether it is saved or shown.
    EXPECT_EQ(download("/download?share=1&path=/extras/b.mkv"), (std::pair{status::ok, std::string("an extra")}));
    EXPECT_EQ(download("/download?share=1&path=/a.mkv", {{field::range, "bytes=6-"}}), (std::pair{status::partial_content, std::string("film")}));
    const auto shown = get("/download/content?share=1&path=/a.mkv&disposition=inline");
    const auto header = [](const model::preview::Response& response, const field name) {
        return std::visit([&](const auto& res) { return std::string(res[name]); }, response);
    };
    EXPECT_TRUE(header(shown, field::content_disposition).starts_with("inline"));
    EXPECT_TRUE(header(get("/download?share=1&path=/a.mkv"), field::content_disposition).starts_with("attachment"));
    EXPECT_FALSE(header(shown, field::etag).empty());
    EXPECT_TRUE(download("/download?share=1&path=/").second.starts_with("PK"));
    // A list that is longer than a frame of the link should be comes like a file.
    for (int i = 0; i < 420; ++i) write("/films/extras/" + std::string(220, 'n') + std::to_string(i) + ".mkv", "x");
    const auto before = connections.load();
    EXPECT_EQ(namesIn(list(visitor, "/extras")).size(), 421u);
    EXPECT_EQ(connections, before + 1);
    // It is on record at home, as any visitor's.
    waitFor([&] { return !share::transfers::Tracker::instance()->ofLink(made["share"]["id"], 10).empty(); }, "home has a record");

    // Asked for as a page, not as somebody signed in at front, and only what a share page has.
    for (const std::string other : {"/preview?share=0&path=/a.mkv", "/download?path=/a.mkv"}) EXPECT_NE(download(other).first, status::ok) << other;
    const auto through = *visitor.socket->through();
    for (const auto& [method, path] : std::vector<std::pair<std::string, std::string>>{{"GET", "/download/conflict"}, {"POST", "/upload/text"}, {"GET", "/download/package"}})
        EXPECT_THROW((void)front::page(through, {.method = method, .path = path, .visitor = {.address = "203.0.113.7"}}), front::Refused) << path;
    const auto raw = [&](json more) {
        json question{{"kind", "page"}, {"request", lane::newRequest()}, {"session", through.token}, {"method", "GET"}, {"path", lane::kList},
                      {"visitor", {{"address", "203.0.113.7"}, {"user_agent", "package-test"}}}};
        question.update(more);
        return refusal([&] { home::fetch(frontCaller, question, [](const json& answer) {
            if (answer.contains("json") && answer["json"]["status"] == 401) throw ops::Denied("401");
        }); });
    };
    EXPECT_EQ(raw(json::object()), "");
    EXPECT_EQ(raw({{"path", "/download/conflict"}}), "invalid");
    EXPECT_EQ(raw({{"path", "/upload/text"}, {"method", "PUT"}}), "invalid");
    EXPECT_EQ(raw({{"params", {{"vault", "1"}}}}), "invalid");
    EXPECT_EQ(raw({{"session", made["public_token"]}}), "denied") << "a link isn't a session";
    EXPECT_EQ(raw({{"session", nullptr}}), "denied");
}

TEST_F(ProxyMirrorLinksTest, ASessionOfOneLinkOpensNoOther) {
    const auto films = make("/films", browse()), rest = make("/other", browse());
    const auto visitor = opened(films["public_token"]);
    EXPECT_EQ(namesIn(list(visitor, "/")), (std::set<std::string>{"a.mkv", "extras"}));
    // The session of the first is only good for the first, also with the other's address.
    const auto other = browser(rest["public_token"]);
    const auto again = enter(other, "open", {{"session_token", visitor.last["session_token"]}});
    EXPECT_NE(again["session_token"], visitor.last["session_token"]);
    EXPECT_EQ(namesIn(list(other, "/")), (std::set<std::string>{"a.mkv", "notes.txt"}));
    EXPECT_EQ(namesIn(list(visitor, "/")), (std::set<std::string>{"a.mkv", "extras"}));

    // A third server that is linked as well, and allowed to hand out links of home's: not these.
    const auto third = link("third", "third-" + vh::test::uniqueTag('n'));
    Peers::setProxy(third.id, {.allow = true});
    (void)Peers::setProxyOffer(third.id, true, std::nullopt, {"https://third.example.com"});
    const auto caller = principalOf(*Peers::byId(third.id));
    const json who{{"address", "203.0.113.7"}, {"user_agent", "package-test"}};
    EXPECT_EQ(refusal([&] { (void)home::visit(caller, {{"kind", "page"}, {"step", "open"}, {"token", films["public_token"]}, {"visitor", who}}); }), "package_unavailable");
    json got;
    home::fetch(caller, {{"kind", "page"}, {"request", lane::newRequest()}, {"session", visitor.last["session_token"]}, {"method", "GET"},
                         {"path", lane::kList}, {"visitor", who}}, [&](json answer) { got = std::move(answer); });
    EXPECT_EQ(got["json"]["status"], 401);

    // The link ends: the page hears it with the next thing it asks for.
    (void)Links::revoke({{"id", films["share"]["id"]}}, sessionOf(sender));
    EXPECT_THROW((void)list(visitor, "/"), front::SessionOver);
    EXPECT_EQ(download("/download?share=1&path=/a.mkv").first, status::unauthorized);
    EXPECT_EQ(refusal([&] { (void)enter(visitor, "open", json::object()); }), "package_unavailable");
}

// Never an empty folder, and never "this link doesn't open".
TEST_F(ProxyMirrorLinksTest, HomeAwayIsSaidAtEveryStep) {
    const auto made = make("/films", browse());
    const auto visitor = opened(made["public_token"]);
    away = true;
    EXPECT_EQ(refusal([&] { (void)enter(browser(made["public_token"]), "open", json::object()); }), "proxy_away");
    EXPECT_EQ(refusal([&] { (void)list(visitor, "/"); }), "proxy_away");
    const auto response = get("/preview?share=1&path=/a.mkv");
    ASSERT_TRUE(std::holds_alternative<protocols::http::string_response>(response));
    const auto& lines = std::get<protocols::http::string_response>(response);
    EXPECT_EQ(lines.result(), status::service_unavailable);
    EXPECT_FALSE(std::string(lines[field::retry_after]).empty());
    EXPECT_NE(lines.body().find("proxy_away"), std::string::npos);
    away = false;
    EXPECT_EQ(namesIn(list(visitor, "/")).size(), 2u);
    // It breaks off in the middle of a file.
    breakAfter = 4;
    write("/films/big.bin", std::string(kBig, 'x'));
    EXPECT_THROW((void)download("/download?share=1&path=/big.bin"), std::exception);
}

// Into a folder of home's, by its own rules for uploads, without a byte of it kept at front.
TEST_F(ProxyMirrorLinksTest, FilesAreUploadedThroughTheLinkedServer) {
    auto small = config::Registry::get();
    small.transfer.part_min_bytes = 1024;
    config::Registry::set(small);
    const auto made = make("/other", {{"link_type", "upload"}, {"allowed_ops", {"upload"}}, {"public_role_assignment", {{"vault_role_name", "share_upload_dropbox"}}}});
    const auto visitor = opened(made["public_token"]);
    const auto lines = [](const model::preview::Response& response) {
        const auto* res = std::get_if<protocols::http::string_response>(&response);
        return res && !res->body().empty() ? json::parse(res->body()) : json::object();
    };
    const auto code = [](const model::preview::Response& response) { return std::visit([](const auto& res) { return res.result(); }, response); };
    const auto post = [&](const std::string& target, const json& body) {
        request req{verb::post, target, 11};
        req.set(field::content_type, "application/json");
        req.body() = body.dump();
        req.prepare_payload();
        return Router::route(std::move(req));
    };
    std::string film(300 * 1024, '\0');
    for (std::size_t i = 0; i < film.size(); ++i) film[i] = static_cast<char>('a' + (i * 7 + i / 4096) % 26);
    const auto begun = post("/upload/sessions?share=1", {{"files", {{{"file_id", "f"}, {"path", "/film.bin"}, {"size", film.size()}}}}});
    ASSERT_EQ(code(begun), status::created) << lines(begun).dump();
    const std::string upload = lines(begun).contains("session_id") ? lines(begun)["session_id"] : lines(begun)["upload_id"];
    // The bytes come from the visitor's connection, a few at a time, while the answer is waited for.
    const auto part = [&](const std::size_t offset, const std::size_t length, const std::size_t breaks = SIZE_MAX, const std::string& file = "f") {
        std::size_t given = 0;
        request req{verb::put, "/upload/sessions/" + upload + "/files/" + file + "?share=1&offset=" + std::to_string(offset), 11};
        return protocols::http::handler::throughPage(req, *visitor.socket->through(), length, [&, given](const std::span<char> out) mutable -> std::size_t {
            if (given >= breaks) throw std::runtime_error("the visitor left");
            const auto n = std::min({out.size(), length - given, std::size_t{10'000}});
            std::copy_n(film.begin() + static_cast<std::ptrdiff_t>(offset + given), n, out.begin());
            given += n;
            return n;
        });
    };
    const auto first = part(0, 200 * 1024);
    EXPECT_EQ(code(first), status::ok) << lines(first).dump();
    // Broken off, it isn't there, and can be sent again.
    EXPECT_EQ(code(part(200 * 1024, 100 * 1024, 50'000)), status::service_unavailable);
    away = true;
    const auto alone = part(200 * 1024, 100 * 1024);
    away = false;
    EXPECT_EQ(code(alone), status::service_unavailable);
    ASSERT_TRUE(lines(alone)["error"].is_object()) << "in the shape the uploading page reads: " << lines(alone).dump();
    EXPECT_EQ(lines(alone)["error"]["code"], "proxy_away");
    const auto before = connections.load();
    EXPECT_EQ(code(part(0, 100, SIZE_MAX, "nothing")), status::not_found) << "refused before a byte of it is asked for";
    EXPECT_EQ(connections, before);
    EXPECT_EQ(code(part(200 * 1024, 100 * 1024)), status::ok);
    const auto done = post("/upload/sessions/" + upload + "/finish?share=1", json::object());
    EXPECT_EQ(code(done), status::ok) << lines(done).dump();
    waitFor([&] { return db::query::fs::Entry::getFSEntryByPath(engine->vault->id, "/other/film.bin") != nullptr; }, "the file is in the vault");
    const auto stored = std::dynamic_pointer_cast<fs::model::File>(db::query::fs::Entry::getFSEntryByPath(engine->vault->id, "/other/film.bin"));
    ASSERT_TRUE(stored);
    const auto reader = engine->openPlaintextReader(stored);
    std::string text(static_cast<std::size_t>(reader->size()), '\0');
    for (std::size_t have = 0; have < text.size();)
        have += reader->read(have, std::span(reinterpret_cast<uint8_t*>(text.data()), text.size()).subspan(have));
    EXPECT_TRUE(text == film);
    // It opens for sending, and shows nothing of what is there.
    EXPECT_NE(refusal([&] { EXPECT_TRUE(namesIn(list(visitor, "/")).empty()); }), "none");
    EXPECT_NE(download("/download?share=1&path=/notes.txt").first, status::ok);
}

// A page of thumbnails asks for all of them at once: they take turns, and a film that somebody downloads doesn't hold them up.
TEST_F(ProxyMirrorLinksTest, AFolderOfPicturesTakesTurns) {
    const auto made = make("/films", browse());
    const auto visitor = opened(made["public_token"]);
    const auto through = *visitor.socket->through();
    std::vector<std::thread> all;
    std::atomic<int> good{0};
    for (int i = 0; i < 40; ++i)
        all.emplace_back([&] {
            const auto answer = front::page(through, {.method = "GET", .path = std::string(lane::kList), .params = {{"path", "/"}},
                                                      .visitor = {.address = "203.0.113.7", .user_agent = "package-test"}});
            if (answer.status == 200) ++good;
        });
    for (auto& one : all) one.join();
    EXPECT_EQ(good, 40);
}

TEST_F(ProxyMirrorLinksTest, OneKindOfKeyOpensNoOther) {
    const auto session = sessionOf(sender);
    const auto made = make("/films");
    const std::string id = made["share"]["id"], token = made["public_token"];
    // A download link that becomes one to look into keeps its key.
    const auto turned = Links::update({{"id", id}, {"link_type", "access"}}, session);
    EXPECT_EQ(turned["share"]["through"]["address"], kAddress);
    (void)Links::update({{"id", id}, {"link_type", "download"}}, session);
    EXPECT_EQ(refusal([&] { (void)Links::create(payload("/films", {{"through", {{"node_id", "nobody"}}}}), session); }), "proxy_unavailable");

    // A share link's key opens no package there, a package's no share link, and one that wasn't given to that server is unknown.
    const auto gift = sendThroughFront({"+/films"});
    EXPECT_EQ(refusalOf("open", {{"token", token}}), "package_unavailable");
    EXPECT_EQ(refusal([&] { (void)enter(browser(gift.token), "open", json::object()); }), "package_unavailable");
    for (const std::string kind : {"share_link", "folder"})
        EXPECT_EQ(refusal([&] { (void)home::visit(frontCaller, {{"kind", kind}, {"step", "open"}, {"token", token}, {"visitor", {{"address", ""}, {"user_agent", ""}}}}); }), "invalid");
    EXPECT_EQ(open(via(token)).code, status::not_found);
    EXPECT_EQ(download("/download/link?via=" + homeRow.node_id + "&t=" + gift.token).first, status::not_found);
    const auto kept = make("/films", {{"through", nullptr}});
    EXPECT_EQ(kept["origin"], kOwn);
    EXPECT_EQ(download("/download/link?via=" + homeRow.node_id + "&t=" + kept["public_token"].get<std::string>()).first, status::not_found);
}

TEST_F(ProxyMirrorLinksTest, ItTakesTheRightToSendThroughAServerThroughout) {
    const auto made = make("/films/a.mkv");
    const std::string id = made["share"]["id"];
    giveRole(sender, "power_user");
    EXPECT_EQ(refusal([&] { (void)Links::create(payload("/films/a.mkv"), sessionOf(sender)); }), "proxy_denied");
    EXPECT_EQ(download(made["url_path"]).first, status::not_found);
    EXPECT_EQ(Links::get({{"id", id}}, sessionOf(sender))["share"]["through"]["problem"], "denied");
    EXPECT_EQ(refusal([&] { (void)Links::rotateToken({{"id", id}}, sessionOf(sender)); }), "proxy_denied");
    EXPECT_EQ(download("/download/link?t=" + made["public_token"].get<std::string>()).first, status::ok) << "and wasn't replaced";
}

// `vh share` and `vh peer proxy-mirror`: the same links and the same switches at the command line.
TEST_F(ProxyMirrorLinksTest, TheCommandLineDoesTheSame) {
    static const auto router = [] {
        if (!runtime::Deps::get().shellUsageManager) runtime::Deps::get().shellUsageManager = std::make_shared<protocols::shell::UsageManager>();
        auto out = std::make_shared<protocols::shell::Router>();
        protocols::shell::commands::registerAllCommands(out);
        return out;
    }();
    const auto vh = [&](const std::string& line, const UserPtr& user) { return vh::test::parity::cli(*router, line, user); };
    const auto vault = std::to_string(engine->vault->id);
    const auto made = [&](const std::string& options) {
        const auto [code, text] = vh("share create " + vault + " /films/a.mkv --json" + options, sender);
        EXPECT_EQ(code, 0) << text;
        return code ? json::object() : json::parse(text);
    };
    EXPECT_NE(vh("share servers " + vault, sender).second.find("files.example.org"), std::string::npos);
    EXPECT_EQ(json::parse(vh("share servers --json", superUser).second)["servers"][0]["addresses"], json{kOwn});

    const auto own = made("");
    EXPECT_EQ(own["origin"], kOwn);
    EXPECT_EQ(download(own["url_path"]).second, "first film");
    EXPECT_FALSE(own["share"]["expires_at"].is_null()) << "a month, when nothing is said";
    EXPECT_EQ(made(" --through files.example.org --expires never --max-downloads 2")["origin"], kSecond);
    const auto through = made(" --through FRONT --name \"For Oma\"");
    EXPECT_EQ(through["origin"], kAddress);
    EXPECT_EQ(through["share"]["public_label"], "For Oma");
    EXPECT_EQ(download(through["url_path"]).second, "first film");
    for (const std::string wrong : {" --through nowhere.example.com", " --expires soon", " --type music", " --max-downloads none"})
        EXPECT_NE(vh("share create " + vault + " /films/a.mkv" + wrong, sender).first, 0) << wrong;
    EXPECT_NE(vh("share create " + vault + " /films/missing.mkv", sender).second.find("There is nothing at"), std::string::npos);
    EXPECT_NE(vh("share create " + vault + " /films/a.mkv --type upload", sender).second.find("into a folder"), std::string::npos);
    EXPECT_NE(vh("share create " + vault + " /films/a.mkv", other).first, 0);

    const auto id = through["share"]["id"].get<std::string>().substr(0, 8);
    EXPECT_NE(vh("share list", sender).second.find(id), std::string::npos);
    EXPECT_NE(vh("share move " + id + " --through here", sender).second.find("--yes"), std::string::npos) << "it asks first";
    EXPECT_EQ(download(through["url_path"]).first, status::ok);
    const auto [code, text] = vh("share move " + id + " --through here --yes", sender);
    EXPECT_EQ(code, 0) << text;
    EXPECT_TRUE(text.starts_with(kOwn)) << text;
    EXPECT_EQ(download(through["url_path"]).first, status::not_found);
    EXPECT_NE(vh("share move " + id + " --through here --yes", sender).second.find("already"), std::string::npos);
    EXPECT_NE(vh("share end " + id + " --yes", other).first, 0) << "not theirs";
    EXPECT_EQ(vh("share end " + id + " --yes", sender).first, 0);
    EXPECT_EQ(vh("share list", sender).second.find(id), std::string::npos);
    EXPECT_NE(vh("share list --all", sender).second.find(id), std::string::npos);

    const auto peer = "peer proxy-mirror " + std::to_string(frontRow.id);
    EXPECT_NE(vh(peer, superUser).second.find("it hands out this server's links: on, at " + std::string(kAddress)), std::string::npos) << vh(peer, superUser).second;
    EXPECT_EQ(vh(peer + " --allow off", superUser).first, 0);
    EXPECT_FALSE(Peers::byId(frontRow.id)->proxy.allowed());
    EXPECT_NE(vh(peer + " --allow maybe", superUser).first, 0);
    EXPECT_NE(vh(peer + " --allow on", sender).first, 0);
}

TEST_F(ProxyMirrorLinksTest, TheAddressIsAskedBeforeALinkIsSent) {
    using share::address::Fetched;
    using share::address::State;
    std::vector<std::string> fetched;
    std::string ip = "203.0.113.20";
    const auto real = [&](const std::string& url) {
        fetched.push_back(url);
        const auto host = url.find('/', url.find("//") + 2);
        return std::visit([&](const auto& res) {
            return Fetched{.status = static_cast<unsigned>(res.result_int()), .etag = std::string(res[field::etag]), .ip = ip};
        }, get(url.substr(host), {}, verb::head));
    };
    const auto check = [&](const std::optional<std::string>& server, const share::address::Fetch& fetch) {
        share::address::setFetchForTesting(fetch);
        const auto out = share::address::check({.server = server});
        EXPECT_FALSE(out.message.empty());
        return out;
    };
    // Its own address, and a linked server's, all the way to here and back. Nobody knows the number a second time.
    const auto own = check(std::nullopt, real);
    EXPECT_EQ(own.state, State::Opens);
    EXPECT_EQ(own.origin, kOwn);
    ASSERT_EQ(fetched.size(), 1u);
    const auto spent = fetched[0];
    EXPECT_EQ(real(spent).status, 404u);
    EXPECT_EQ(check(frontRow.node_id, real).state, State::Opens);
    EXPECT_TRUE(fetched.back().starts_with(std::string(kAddress) + "/download/link?t=")) << fetched.back();
    away = true;
    EXPECT_EQ(check(frontRow.node_id, real).state, State::Away);
    away = false;
    // What it says holds for a moment: a hundred people opening the dialog ask once.
    const auto before = fetched.size();
    (void)check(std::nullopt, real);
    (void)share::address::check();
    EXPECT_EQ(fetched.size(), before + 1);
    for (const auto* inside : {"10.0.0.5", "192.168.1.2", "172.20.0.1", "127.0.0.1", "fd00::1", "::ffff:10.0.0.5"}) {
        ip = inside;
        EXPECT_EQ(check(std::nullopt, real).state, State::OpensInside) << inside;
    }
    const auto says = [](const Fetched& answer) { return [answer](const std::string&) { return answer; }; };
    EXPECT_EQ(check(std::nullopt, says({.trouble = Fetched::Trouble::Name})).state, State::NoName);
    EXPECT_EQ(check(std::nullopt, says({.trouble = Fetched::Trouble::Connection})).state, State::NoAnswer);
    EXPECT_EQ(check(std::nullopt, says({.trouble = Fetched::Trouble::Certificate})).state, State::Certificate);
    EXPECT_EQ(check(std::nullopt, says({.status = 200, .etag = "\"1\""})).state, State::Elsewhere) << "a router's page, for one";
    // One nobody has added yet can be tried first, by who may add it, and is suggested when this server knows it from somewhere.
    withPublicAddresses({kAddress});
    const std::string site = "# Generated by 'vh setup nginx'.\n# Do not edit manually; rerun CLI setup to apply managed changes.\n"
                             "# Web domain: files.example.org\nserver {\n    listen 443 ssl;\n}\n";
    EXPECT_EQ(share::address::nginxDomain(site), "files.example.org");
    for (const std::string& other : {site.substr(2), std::string("# Generated by 'vh setup nginx'.\n# Web domain: a.example.org\nlisten 80;\n"), std::string()})
        EXPECT_EQ(share::address::nginxDomain(other), std::nullopt) << other;
    auto passkeys = config::Registry::get();
    passkeys.auth.webauthn.origins = {kAddress, "https://vault.example.org", "http://localhost:3000"};
    config::Registry::set(passkeys);
    const auto suggested = protocols::ws::handler::PeerProxy::suggestAddresses(sessionOf(superUser))["addresses"];
    EXPECT_NE(std::ranges::find(suggested, json("https://vault.example.org")), suggested.end());
    EXPECT_EQ(std::ranges::find(suggested, json(kAddress)), suggested.end()) << "it has that one";
    EXPECT_EQ(refusal([&] { (void)protocols::ws::handler::PeerProxy::suggestAddresses(sessionOf(sender)); }), "denied");
    withPublicAddresses({});
    EXPECT_EQ(check(std::nullopt, real).state, State::NoAddress);
    share::address::setFetchForTesting({});
}

// ---- what the server with the public address sees of it, and what it can end

class ProxyMirrorControlTest : public ProxyMirrorLinksTest {
protected:
    void SetUp() override {
        ProxyMirrorLinksTest::SetUp();
        if (IsSkipped()) return;
        (void)sql("DELETE FROM share_traffic WHERE $1 = ''", "");  // home is the same server in every test
    }
    // What front would tell home in its next offer.
    void tellHome() const {
        (void)Peers::setProxyOffer(frontRow.id, true, std::nullopt, {kAddress, kSecond}, peer::proxy_links::stoppedOf(homeRow.node_id));
    }
    [[nodiscard]] static json overview() {
        const auto out = ops::proxy_mirror::toJson(ops::proxy_mirror::list(superUser));
        EXPECT_EQ(problemsOf("peer.proxy.list", out), "");
        return out;
    }
    [[nodiscard]] json fromHome(const json& all) const {
        for (const auto& server : all["servers"])
            if (server["node_id"] == homeRow.node_id) return server;
        return nullptr;
    }
    [[nodiscard]] json lineOf(const std::string& id) const {
        const auto server = fromHome(overview());
        if (server.is_object())
            for (const auto& link : server["links"])
                if (link["id"] == id) return link;
        return nullptr;
    }
    void stop(const std::string& id, const bool stopped = true) const { ops::proxy_mirror::setStopped(superUser, homeRow.node_id, id, stopped); }
};

TEST_F(ProxyMirrorControlTest, AnAdminSeesWhatGoesThroughAndNothingIsKeptOfIt) {
    const auto film = make("/films/a.mkv", {{"name", "The first film"}});
    const auto folder = make("/films", browse({{"name", "All of them"}}));
    const auto gift = sendThroughFront({"+/films"}, {.name = "Christmas 1999", .recipient = "Oma"});
    const std::string id = film["share"]["id"];
    EXPECT_THROW((void)ops::proxy_mirror::list(sender), ops::Denied);

    // Before anybody came with one: home says what it has given out, and what it is called.
    auto line = lineOf(id);
    EXPECT_EQ(line["name"], "The first film");
    EXPECT_EQ(line["kind"], "download");
    EXPECT_EQ(line["address"], kAddress);
    EXPECT_EQ(line["used_at"], nullptr);
    EXPECT_EQ(line["period_bytes"], 0);
    EXPECT_EQ(lineOf(folder["share"]["id"])["kind"], "access");
    EXPECT_EQ(lineOf(gift.id)["kind"], "package");
    EXPECT_EQ(lineOf(gift.id)["name"], "Christmas 1999");

    EXPECT_EQ(download(film["url_path"]).first, status::ok);
    EXPECT_EQ(download(film["url_path"], {{field::range, "bytes=6-"}}).first, status::partial_content);
    line = lineOf(id);
    EXPECT_EQ(line["period_bytes"], std::string("first film").size() + std::string("film").size()) << "what went out, twice";
    EXPECT_EQ(line["month_bytes"], line["period_bytes"]);
    EXPECT_TRUE(line["used_at"].is_number());
    const auto server = fromHome(overview());
    EXPECT_EQ(server["period_bytes"], line["period_bytes"]);
    EXPECT_EQ(server["answered"], true);

    // It is all this server has of them, and it is on none of its own lists.
    const auto kept = sql("SELECT coalesce(string_agg(row_to_json(p)::text, ' '), '') FROM proxy_link p WHERE p.node_id = $1", homeRow.node_id);
    for (const auto& word : std::vector<std::string>{"first film", "The first", "Christmas", "films", "Oma", film["public_token"].get<std::string>()})
        EXPECT_EQ(kept.find(word), std::string::npos) << word;

    // With home away they are still there to be ended, without their names. One that home ended since is gone as soon as it says so.
    away = true;
    EXPECT_EQ(lineOf(id)["name"], nullptr);
    EXPECT_EQ(fromHome(overview())["answered"], false);
    away = false;
    (void)Links::revoke({{"id", folder["share"]["id"]}}, sessionOf(sender));
    EXPECT_EQ(lineOf(folder["share"]["id"]), nullptr);
}

TEST_F(ProxyMirrorControlTest, AnEndedLinkStaysEnded) {
    write("/big.bin", std::string(kBig, 'x'));
    const auto made = make("/big.bin");
    const std::string id = made["share"]["id"], token = made["public_token"];
    auto running = streamOf(get(made["url_path"]));
    std::vector<uint8_t> buffer(64 * 1024);
    uint64_t got = running.reader->read(0, buffer);
    waitFor([&] { return lineOf(id)["running"] == 1; }, "it is seen running");

    EXPECT_THROW(ops::proxy_mirror::setStopped(sender, homeRow.node_id, id, true), ops::Denied);
    EXPECT_THROW(stop("00000000-0000-4000-8000-000000000000"), ops::NotFound);
    stop(id);
    stop(id);   // ended already: no second event
    EXPECT_TRUE(audit::Trail::instance()->flushNow());
    EXPECT_EQ(sql("SELECT count(*)::text FROM audit_event WHERE action = 'proxy.link.stop' AND details::jsonb->>'link' = $1", id), "1");
    EXPECT_THROW(for (;;) got += running.reader->read(got, buffer), std::runtime_error) << "what runs ends";
    EXPECT_LT(got, kBig);
    running.reader.reset();

    // Home hasn't heard of it, or doesn't care: the visitor gets nothing, and what they get for any link that isn't one.
    const auto unknown = download("/download/link?via=" + homeRow.node_id + "&t=" + std::string(token.rbegin(), token.rend()));
    EXPECT_EQ(download(made["url_path"]), unknown);
    const auto visitor = browser(token);
    EXPECT_EQ(refusal([&] { (void)enter(visitor, "open", json::object()); }), lane::kUnavailable);
    // Nor after a restart.
    peer::proxy_links::forgetForTesting();
    EXPECT_EQ(download(made["url_path"]).first, status::not_found);
    const auto line = lineOf(id);
    EXPECT_EQ(line["stopped_by"], superUser->name());
    EXPECT_TRUE(line["stopped_at"].is_number());

    // Home is told, and refuses it itself. Its sender sees why, and gets it going again at another server.
    tellHome();
    EXPECT_THROW((void)home::visit(frontCaller, {{"kind", "page"}, {"step", "open"}, {"token", token}, {"visitor", {{"address", "203.0.113.7"}, {"user_agent", ""}}}}),
                 ops::Refused);
    const auto seen = Links::get({{"id", id}}, sessionOf(sender));
    EXPECT_EQ(seen["share"]["through"]["problem"], "stopped") << seen.dump();
    EXPECT_TRUE(seen["share"]["through"]["message"].get<std::string>().starts_with("An admin of front")) << seen.dump();
    const auto moved = Links::update({{"id", id}, {"through", json::object()}}, sessionOf(sender));
    EXPECT_EQ(moved["share"]["through"]["problem"], nullptr);
    EXPECT_EQ(download(moved["url_path"]).first, status::ok);
    // It can't be given to the same server again: only an admin there can allow it.
    const json there{{"id", id}, {"through", {{"node_id", frontRow.node_id}}}};
    EXPECT_EQ(refusal([&] { (void)Links::update(there, sessionOf(sender)); }), "proxy_unavailable");
    EXPECT_EQ(download(moved["url_path"]).first, status::ok) << "it stays where it was";
    stop(id, false);
    tellHome();
    const auto back = Links::update(there, sessionOf(sender));
    EXPECT_EQ(download(back["url_path"]).first, status::ok);
}

TEST_F(ProxyMirrorControlTest, AnEndedLinkClosesItsPageAndItsUploads) {
    const auto made = make("/films", browse());
    const auto visitor = opened(made["public_token"]);
    EXPECT_FALSE(namesIn(list(visitor, "/")).empty());
    stop(made["share"]["id"]);
    EXPECT_THROW((void)list(visitor, "/"), front::SessionOver) << "the page opens the link again, and hears that it isn't available";
    EXPECT_EQ(download("/download?share=1&path=/a.mkv").first, status::unauthorized);
    EXPECT_EQ(refusal([&] { (void)enter(visitor, "open", json::object()); }), lane::kUnavailable);

    // Another link of the same server goes on, and a gift is ended like a link.
    const auto other = make("/films/a.mkv");
    EXPECT_EQ(download(other["url_path"]).first, status::ok);
    const auto gift = sendThroughFront({"+/films"});
    EXPECT_EQ(refusalOf("open", {{"token", gift.token}}), "");
    stop(gift.id);
    EXPECT_EQ(refusalOf("open", {{"token", gift.token}}), lane::kUnavailable);
    EXPECT_EQ(open(via(gift.token)).code, status::not_found);
    // Moved here it opens again, and a move back that is refused leaves it that way.
    tellHome();
    (void)packages::update(sender, gift.id, {.place = share::through::Place{}});
    const auto key = packages::token(sender, gift.id);
    EXPECT_EQ(refusal([&] { (void)packages::update(sender, gift.id, {.place = share::through::Place{.server = frontRow.node_id, .address = {}}}); }), "proxy_unavailable");
    EXPECT_EQ(packages::token(sender, gift.id), key);
    EXPECT_EQ(open(key).code, status::ok);
}

// The trail of the server that has the link says who ended it, once.
TEST_F(ProxyMirrorControlTest, HomeWritesDownWhatWasEndedThere) {
    const auto made = make("/films/a.mkv");
    const std::string id = made["share"]["id"];
    const auto connection = protocols::ws::Session::peerForTesting(std::make_shared<peer::Principal>(frontCaller));
    const auto offer = [&](const json& stopped) {
        ops::peers::proxyOfferReceived(connection, {{"serves", true}, {"allows", nullptr}, {"addresses", {kAddress}}, {"stopped", stopped}});
        return Peers::byId(frontRow.id)->proxy.stopped;
    };
    EXPECT_EQ(offer(json{id}), std::vector<std::string>{id});
    EXPECT_EQ(offer(json{id}), std::vector<std::string>{id});
    EXPECT_TRUE(offer(json::array()).empty());
    EXPECT_THROW((void)offer(json{"' OR 1=1"}), ops::Invalid);
}

TEST_F(ProxyMirrorControlTest, OwnLinksAreCountedApart) {
    const auto own = make("/films/a.mkv", {{"through", nullptr}});
    // As the listener sends it, which says how far it is.
    auto stream = streamOf(get(own["url_path"]));
    ASSERT_TRUE(stream.onSent);
    stream.onSent(4);
    stream.onSent(10);
    stream.onSent(10);
    EXPECT_EQ(overview()["own"]["period_bytes"], 10);
    (void)get(own["url_path"], {}, verb::head);
    EXPECT_EQ(overview()["own"]["period_bytes"], 10);
    EXPECT_EQ(fromHome(overview())["period_bytes"], 0);
    // It is written down, by the hour.
    EXPECT_EQ(sql("SELECT sum(bytes)::text FROM share_traffic WHERE node_id = $1", ""), "10");
}

// One limit for everything together: two downloads share it, and a change counts for what runs.
TEST_F(ProxyMirrorControlTest, TwoDownloadsShareTheSpeed) {
    constexpr uint64_t kSpeed = 4'000'000;
    write("/big.bin", std::string(kBig, 'x'));
    const auto made = make("/big.bin");
    EXPECT_THROW((void)ops::peers::setProxy(superUser, frontRow.node_id, {.speed = 10}), ops::Invalid);
    EXPECT_EQ(ops::peers::setProxy(superUser, frontRow.node_id, {.speed = kSpeed}).proxy.speed, kSpeed);
    const auto fetch = [&] {
        auto stream = streamOf(get(made["url_path"]));
        std::vector<uint8_t> buffer(256 * 1024);
        uint64_t got = 0;
        while (got < kBig) got += stream.reader->read(got, buffer);
    };
    const auto start = std::chrono::steady_clock::now();
    auto one = std::async(std::launch::async, fetch), two = std::async(std::launch::async, fetch);
    one.get();
    two.get();
    const auto took = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    const auto should = 2.0 * static_cast<double>(kBig) / static_cast<double>(kSpeed);
    EXPECT_GT(took, should * 0.9);
    EXPECT_LT(took, should * 1.25) << "a loaded machine is slower, not faster";

    // At 100 KB a second this one would take half a minute.
    (void)ops::peers::setProxy(superUser, frontRow.node_id, {.speed = 100'000});
    auto slow = std::async(std::launch::async, fetch);
    std::this_thread::sleep_for(300ms);
    EXPECT_EQ(slow.wait_for(0ms), std::future_status::timeout);
    EXPECT_EQ(ops::peers::setProxy(superUser, frontRow.node_id, {.speed = 0}).proxy.speed, std::nullopt);
    EXPECT_EQ(slow.wait_for(10s), std::future_status::ready);
    slow.get();
}

// ---- the quota for links (share/Quota.hpp)

class ProxyMirrorQuotaTest : public ProxyMirrorControlTest {
protected:
    void SetUp() override {
        ProxyMirrorControlTest::SetUp();
        if (IsSkipped()) return;
        clear();
        withPublicAddresses({kAddress});
    }
    void TearDown() override {
        if (skipTests) return;
        share::quota::setKeptForTesting(share::quota::kKept);
        share::through::setAskRoomForTesting({});
        quota(3'000'000'000'000, "1d", false);
        ProxyMirrorControlTest::TearDown();
    }

    template <class... Values>
    static std::string run(const std::string& statement, const Values&... values) {
        return db::Transactions::exec("ProxyMirrorQuotaTest::run", [&](pqxx::work& txn) {
            const auto rows = txn.exec(statement, pqxx::params{values...});
            return rows.empty() ? std::string{} : rows[0][0].as<std::string>("");
        });
    }
    static void clear() {
        (void)run("DELETE FROM share_traffic");
        restart();
        notifications::share_quota::forgetForTesting();
    }
    // Everything a server that starts again has forgotten.
    static void restart() {
        share::traffic::Meter::instance()->forgetForTesting();
        share::quota::forgetForTesting();
    }
    static void quota(const uint64_t volume, const std::string& period = "1d", const bool on = true) {
        auto config = config::Registry::get();
        config.sharing.enable_max_share_bandwidth = on;
        config.sharing.max_share_bandwidth_volume_bytes = volume;
        config.sharing.max_share_bandwidth_period = period;
        config::Registry::set(config);
    }
    // What had gone through in the hour that long ago.
    static void used(const int hoursAgo, const uint64_t bytes) {
        share::traffic::Meter::instance()->flush();
        (void)run("INSERT INTO share_traffic (hour, node_id, link_id, bytes) VALUES (date_trunc('hour', now()) - make_interval(hours => $1::int), 'before', '', $2::bigint) "
                  "ON CONFLICT (hour, node_id, link_id) DO UPDATE SET bytes = EXCLUDED.bytes", hoursAgo, bytes);
        share::traffic::Meter::instance()->forgetForTesting();
    }
    [[nodiscard]] static std::time_t hour(const int fromNow) {
        const auto now = std::time(nullptr);
        return now - now % 3600 + fromNow * 3600;
    }

    struct Refusal {
        status code{};
        std::map<std::string, std::string> said{};  // X-Vaulthalla-Quota
        std::string text{}, retryAfter{}, location{};
        [[nodiscard]] uint64_t number(const std::string& name) const { return said.contains(name) ? std::stoull(said.at(name)) : 0; }
    };
    [[nodiscard]] static Refusal refused(const model::preview::Response& response) {
        Refusal out;
        std::string header;
        std::visit([&](const auto& res) {
            out.code = res.result();
            header = std::string(res["X-Vaulthalla-Quota"]);
            out.retryAfter = std::string(res[field::retry_after]);
            out.location = std::string(res[field::location]);
        }, response);
        if (const auto* res = std::get_if<protocols::http::string_response>(&response)) out.text = res->body();
        std::istringstream parts(header);
        for (std::string part; std::getline(parts >> std::ws, part, ';');)
            if (const auto at = part.find('='); at != std::string::npos) out.said.emplace(part.substr(0, at), part.substr(at + 1));
        return out;
    }
    // Somebody else, somewhere else.
    [[nodiscard]] static model::preview::Response getFrom(const std::string& address, const std::string& target, const std::string& range = {}) {
        request req{verb::get, target, 11};
        req.set("X-Real-IP", address);
        if (!range.empty()) req.set(field::range, range);
        return Router::route(std::move(req));
    }
};

TEST_F(ProxyMirrorQuotaTest, SwitchedOffItOnlyCounts) {
    quota(5, "1d", false);
    const auto made = make("/films/a.mkv");
    EXPECT_EQ(download(made["url_path"]).first, status::ok);
    const auto all = overview();
    EXPECT_EQ(all["quota"], nullptr);
    EXPECT_EQ(all["period"], "1d");
    EXPECT_EQ(fromHome(all)["period_bytes"], 10);
    EXPECT_EQ(front::room(homeCaller)["quota"], nullptr);
    // Switched on, it knows what went through before.
    quota(100);
    EXPECT_EQ(overview()["quota"], (json{{"volume", 100}, {"used", 10}, {"reserved", 0}, {"left", 90}}));
    EXPECT_EQ(front::room(homeCaller)["quota"], (json{{"volume", 100}, {"left", 90}, {"period", "1d"}}));
    EXPECT_THROW((void)front::room(frontCaller), ops::Refused) << "it hands out nothing for that one";
}

TEST_F(ProxyMirrorQuotaTest, WhatDoesNotFitNeverStarts) {
    quota(100);
    used(20, 3);
    used(5, 92);
    const auto made = make("/films/a.mkv", {{"max_downloads", 1}});
    const std::string id = made["share"]["id"], url = made["url_path"], token = made["public_token"];

    // A program: all of it in a few lines, and never as the file.
    const auto program = refused(get(url));
    EXPECT_EQ(program.code, status::service_unavailable);
    EXPECT_EQ(program.number("needs"), 10u);
    EXPECT_EQ(program.number("left"), 5u);
    EXPECT_EQ(program.number("volume"), 100u);
    EXPECT_EQ(program.said.at("period"), "1d");
    // The three bytes of twenty hours ago aren't enough; those of five hours ago are, when that hour is a day old.
    EXPECT_EQ(static_cast<std::time_t>(program.number("room")), hour(-5 + 1 + 24));
    EXPECT_NEAR(std::stod(program.retryAfter), static_cast<double>(hour(20) - std::time(nullptr)), 5);
    const auto reference = program.said.at("reference");
    for (const std::string words : {"needs 10 B", "5 B left of 100 B per day", "files.example.com", "There should be room from about", "Reference: "})
        EXPECT_NE(program.text.find(words), std::string::npos) << words << "\n" << program.text;
    EXPECT_NE(program.text.find(reference), std::string::npos);
    // The question of a page, and a browser, which comes out on the link's page.
    const auto question = refused(get(url, {}, verb::head));
    EXPECT_EQ(question.code, status::service_unavailable);
    EXPECT_EQ(question.said, program.said) << "the same reference, too";
    const auto browser = refused(get(url, {{field::accept, "text/html,application/xhtml+xml"}}));
    EXPECT_EQ(browser.code, status::see_other);
    EXPECT_EQ(browser.location, "/share#" + token + "." + homeRow.node_id);

    // Home began nothing: it isn't one of the downloads the link allows. Its sender hears of it.
    EXPECT_EQ(connections, 0);
    EXPECT_EQ(sql("SELECT download_count::text FROM share_link WHERE id::text = $1", id), "0");
    waitFor([&] { return run("SELECT count(*)::text FROM share_refusal") == "1"; }, "home is told");
    auto seen = Links::get({{"id", id}}, sessionOf(sender))["share"]["transfers"]["refused"];
    ASSERT_TRUE(seen.is_object()) << seen.dump();
    EXPECT_EQ(seen["reference"], reference);
    EXPECT_EQ(seen["needs"], 10);
    EXPECT_EQ(problemsOf("share.link.get", Links::get({{"id", id}}, sessionOf(sender))), "");

    // It still fits a little one, and this server's own links go on.
    EXPECT_EQ(download(url, {{field::range, "bytes=6-"}}), (std::pair{status::partial_content, std::string("film")}));
    EXPECT_EQ(download(make("/films/a.mkv", {{"through", nullptr}})["url_path"]).first, status::ok);

    // Bigger than all of it: there is no time to name.
    quota(9);
    const auto never = refused(get(url));
    EXPECT_EQ(never.code, status::service_unavailable);
    EXPECT_FALSE(never.said.contains("room"));
    EXPECT_EQ(never.retryAfter, "");
    EXPECT_NE(never.text.find("can never start"), std::string::npos);
}

TEST_F(ProxyMirrorQuotaTest, ItIsSaidWhereverADownloadCanBegin) {
    quota(12);
    used(1, 5);
    const auto folder = make("/films", browse());
    const auto visitor = opened(folder["public_token"]);
    EXPECT_FALSE(namesIn(list(visitor, "/")).empty()) << "looking around goes on";
    for (const auto method : {verb::get, verb::head}) {
        const auto file = refused(get("/download?share=1&path=/a.mkv", {}, method));
        EXPECT_EQ(file.code, status::service_unavailable);
        EXPECT_EQ(file.number("needs"), 10u);
        EXPECT_EQ(refused(get("/download?share=1&path=/", {}, method)).code, status::service_unavailable) << "all of it, as a ZIP";
    }
    EXPECT_EQ(json::parse(refused(get("/download?share=1&path=/a.mkv")).text)["code"], "share_quota");
    EXPECT_EQ(refused(get("/download/content?share=1&path=/a.mkv")).code, status::service_unavailable);

    const auto gift = sendThroughFront({"+/films/a.mkv"});
    EXPECT_EQ(refusalOf("open", {{"token", gift.token}}), "") << "the page opens, and says it";
    const auto asked = refused(get("/download/package?t=" + via(gift.token), {}, verb::head));
    EXPECT_EQ(asked.code, status::service_unavailable);
    EXPECT_GE(asked.number("needs"), 10u);

    // Nobody who the link doesn't open for hears any of it.
    const auto stranger = refused(get("/download/link?via=" + homeRow.node_id + "&t=nothing"));
    EXPECT_EQ(stranger.code, status::not_found);
    EXPECT_TRUE(stranger.said.empty());
}

TEST_F(ProxyMirrorQuotaTest, TwoAreNotPromisedTheSameRoom) {
    write("/big.bin", std::string(kBig, 'x'));
    quota(kBig + kBig / 2);
    const auto made = make("/big.bin");
    auto running = streamOf(getFrom("203.0.113.7", made["url_path"]));
    std::vector<uint8_t> buffer(64 * 1024);
    uint64_t got = running.reader->read(0, buffer);
    const auto second = refused(getFrom("198.51.100.1", made["url_path"]));
    EXPECT_EQ(second.code, status::service_unavailable);
    EXPECT_EQ(second.number("left"), kBig / 2) << "what the first will still take is not left";
    const auto now = overview()["quota"];
    EXPECT_EQ(now["reserved"].get<uint64_t>() + now["used"].get<uint64_t>(), kBig);
    while (got < kBig) got += running.reader->read(got, buffer);
    running.reader.reset();
    EXPECT_EQ(overview()["quota"]["reserved"], 0);
    // One that nobody took a byte of keeps nothing.
    quota(3 * kBig);
    { const auto unread = streamOf(getFrom("198.51.100.1", made["url_path"])); }
    EXPECT_EQ(overview()["quota"]["reserved"], 0);
}

TEST_F(ProxyMirrorQuotaTest, WhatHasStartedAlsoEnds) {
    write("/big.bin", std::string(kBig, 'x'));
    quota(kBig + 1000);
    const auto made = make("/big.bin");
    std::vector<uint8_t> buffer(64 * 1024);
    uint64_t got = 0;
    const auto take = [&](const char* address, const uint64_t first, const uint64_t most) {
        auto stream = streamOf(getFrom(address, made["url_path"], first ? "bytes=" + std::to_string(first) + "-" : ""));
        for (uint64_t had = 0; stream.reader && had < most && had < stream.length;) {
            const auto n = stream.reader->read(stream.offset + had, buffer);
            had += n;
            got = std::max(got, stream.offset + had);
        }
    };
    take("203.0.113.7", 0, kBig / 2);
    ASSERT_GE(got, kBig / 2);
    EXPECT_EQ(overview()["quota"]["reserved"], kBig - got);
    // This server's own links have used up the rest since.
    used(1, 5000);
    EXPECT_EQ(overview()["quota"]["left"], 0);
    EXPECT_EQ(refused(getFrom("198.51.100.1", made["url_path"])).code, status::service_unavailable) << "nobody else begins";
    // What was lost on the way is asked for again, from another network even.
    take("198.51.100.77", got - 30'000, 100'000);
    EXPECT_GT(got, kBig / 2);
    take("198.51.100.77", got, kBig);
    EXPECT_EQ(got, kBig);
    EXPECT_EQ(overview()["quota"]["reserved"], 0);

    // Nobody waits for ever for somebody who left.
    quota(4 * kBig);
    got = 0;
    take("203.0.113.7", 0, kBig / 2);
    EXPECT_GT(overview()["quota"]["reserved"], 0);
    share::quota::setKeptForTesting(0ms);
    EXPECT_EQ(overview()["quota"]["reserved"], 0);
}

TEST_F(ProxyMirrorQuotaTest, RoomComesBackWithTime) {
    quota(100, "1d");
    used(23, 95);
    const auto made = make("/films/a.mkv");
    EXPECT_EQ(refused(get(made["url_path"])).code, status::service_unavailable);
    restart();
    EXPECT_EQ(refused(get(made["url_path"])).code, status::service_unavailable) << "it is written down";
    const auto told = [&] { return Links::get({{"id", made["share"]["id"]}}, sessionOf(sender))["share"]["transfers"]["refused"]; };
    waitFor([&] { return told().is_object(); }, "its sender sees that it was refused");
    (void)run("UPDATE share_refusal SET refused_at = refused_at - interval '2 seconds'");  // starts are kept in whole seconds
    clear();
    used(26, 95);
    EXPECT_EQ(download(made["url_path"]).first, status::ok);
    waitFor([&] { return told().is_null(); }, "and no more, once a download has started since");
    // A longer look has them again.
    quota(100, "1w");
    EXPECT_EQ(overview()["quota"]["used"], 105);
    EXPECT_EQ(refused(get(made["url_path"])).said.at("period"), "1w");
    clear();
    used(24 * 8, 95);
    EXPECT_EQ(overview()["quota"]["used"], 0);
    quota(100, "1m");
    EXPECT_EQ(overview()["quota"]["used"], 95);
}

TEST_F(ProxyMirrorQuotaTest, AnUploadIsLetInAsAWhole) {
    auto small = config::Registry::get();
    small.transfer.part_min_bytes = 1024;
    config::Registry::set(small);
    quota(250'000);
    const auto made = make("/other", {{"link_type", "upload"}, {"allowed_ops", {"upload"}}, {"public_role_assignment", {{"vault_role_name", "share_upload_dropbox"}}}});
    const auto visitor = opened(made["public_token"]);
    const auto post = [&](const std::string& target, const json& body) {
        request req{verb::post, target, 11};
        req.set(field::content_type, "application/json");
        req.body() = body.dump();
        req.prepare_payload();
        return Router::route(std::move(req));
    };
    const auto part = [&](const std::string& upload, const std::string& file, const std::size_t offset, const std::size_t length) {
        std::size_t given = 0;
        request req{verb::put, "/upload/sessions/" + upload + "/files/" + file + "?share=1&offset=" + std::to_string(offset), 11};
        return refused(protocols::http::handler::throughPage(req, *visitor.socket->through(), length, [&, given](const std::span<char> out) mutable -> std::size_t {
            const auto n = std::min(out.size(), length - given);
            std::ranges::fill(out.first(n), 'u');
            given += n;
            return n;
        })).code;
    };
    // Two that fit one by one, and not together.
    const auto tooMuch = refused(post("/upload/sessions?share=1", {{"files", {{{"file_id", "a"}, {"path", "/a.bin"}, {"size", 150'000}},
                                                                             {{"file_id", "b"}, {"path", "/b.bin"}, {"size_bytes", 150'000}}}}}));
    EXPECT_EQ(tooMuch.code, status::service_unavailable);
    EXPECT_EQ(tooMuch.number("needs"), 300'000u);
    EXPECT_EQ(tooMuch.said.at("upload"), "1");
    EXPECT_EQ(json::parse(tooMuch.text)["error"]["code"], "share_quota") << "in the shape the uploading page reads";
    EXPECT_NE(tooMuch.text.find("This upload"), std::string::npos);
    EXPECT_EQ(run("SELECT count(*)::text FROM upload_session"), "0") << "home was asked nothing";

    const auto begun = post("/upload/sessions?share=1", {{"files", {{{"file_id", "a"}, {"path", "/a.bin"}, {"size", 200'000}}}}});
    const auto* res = std::get_if<protocols::http::string_response>(&begun);
    ASSERT_TRUE(res);
    ASSERT_EQ(res->result(), status::created) << res->body();
    const std::string upload = json::parse(res->body())["upload_id"];
    EXPECT_EQ(overview()["quota"]["reserved"], 200'000);
    used(1, 1'000'000);
    EXPECT_EQ(part(upload, "a", 0, 120'000), status::ok) << "it was let in, so it ends";
    EXPECT_EQ(overview()["quota"]["reserved"], 80'000);
    EXPECT_EQ(part(upload, "a", 120'000, 80'000), status::ok);
    EXPECT_EQ(refused(post("/upload/sessions/" + upload + "/finish?share=1", json::object())).code, status::ok);
    EXPECT_EQ(overview()["quota"]["reserved"], 0);
}

TEST_F(ProxyMirrorQuotaTest, WhoeverSharesHearsOfItFirst) {
    share::through::setAskRoomForTesting([this](const uint32_t peerId) -> std::optional<json> {
        EXPECT_EQ(peerId, frontRow.id);
        return away ? std::nullopt : std::make_optional(front::room(homeCaller));
    });
    EXPECT_EQ(share::through::room(frontRow.node_id), (json{{"quota", nullptr}}));
    quota(1000, "1w");
    used(3, 400);
    const auto room = share::through::room(frontRow.node_id);
    EXPECT_EQ(problemsOf("share.through.room", room), "");
    EXPECT_EQ(room["quota"], (json{{"volume", 1000}, {"left", 600}, {"period", "1w"}}));
    away = true;
    EXPECT_EQ(refusal([&] { (void)share::through::room(frontRow.node_id); }), "proxy_away");
    EXPECT_THROW((void)share::through::room("somebody"), ops::Invalid);

    // What the other server says of a refusal is checked like everything it says.
    away = false;
    const auto made = make("/films/a.mkv");
    const std::string id = made["share"]["id"];
    json said{{"link_id", id}, {"upload", false}, {"needs", 10}, {"left", 5}, {"volume", 100}, {"period", "1d"}, {"room", 1'900'000'000}, {"reference", "7F3K-92QD"}};
    EXPECT_EQ(problemsOf("peer.proxy.refused", home::refused(frontCaller, said)), "");
    for (const auto& [name, value] : std::map<std::string, json>{{"needs", -1}, {"volume", 0}, {"period", "1y"}, {"reference", "<b>"}, {"link_id", "x"}}) {
        auto wrong = said;
        wrong[name] = value;
        EXPECT_THROW((void)home::refused(frontCaller, wrong), ops::Error) << name;
    }
    const auto own = make("/films/a.mkv", {{"through", nullptr}});
    said["link_id"] = own["share"]["id"];
    EXPECT_THROW((void)home::refused(frontCaller, said), ops::Error) << "it wasn't given that one";
    const auto standing = [&] { return Links::get({{"id", id}}, sessionOf(sender))["share"]["transfers"]["refused"]; };
    EXPECT_EQ(standing()["reference"], "7F3K-92QD");
    // Moved to another server, it is no news any more.
    (void)Links::update({{"id", id}, {"through", json::object()}}, sessionOf(sender));
    EXPECT_EQ(standing(), nullptr);
}

}
