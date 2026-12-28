// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Downloads through share links against a real vault: accounts with real roles, encrypted files, the share tables, and the
// direct link a recipient opens. A folder's ZIP is continued, ended with its link, and compared byte for byte.
#include "../helpers/db_suite.hpp"
#include "config/Config.hpp"
#include "config/Registry.hpp"
#include "db/query/fs/Cache.hpp"
#include "db/query/fs/Entry.hpp"
#include "db/query/share/AuditEvent.hpp"
#include "db/query/share/Link.hpp"
#include "db/model/ListQueryParams.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/File.hpp"
#include "ops/Error.hpp"
#include "ops/Roles.hpp"
#include "ops/Users.hpp"
#include "ops/Vaults.hpp"
#include "protocols/http/Access.hpp"
#include "protocols/http/Router.hpp"
#include "rbac/Actor.hpp"
#include "rbac/PolicyEpoch.hpp"
#include "share/AuditEvent.hpp"
#include "share/Manager.hpp"
#include "share/TargetResolver.hpp"
#include "share/Token.hpp"
#include "share/Transfers.hpp"
#include "storage/ContentChecksum.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>
#include <pqxx/pqxx>

#include <algorithm>
#include <functional>
#include <limits>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace vh::test_share_downloads_db {

using namespace vh::protocols::http;
using UserPtr = std::shared_ptr<rbac::identities::User>;

class ShareDownloadDbTest : public vh::test::db::Suite {
protected:
    inline static UserPtr sharer;
    std::shared_ptr<storage::Engine> engine;
    std::shared_ptr<share::Manager> manager;

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_share_downloads_db")) return;
        const auto created = ops::users::create(superUser, {.name = "download_sharer", .role = "unprivileged",
                                                            .password = std::string("Share-Download-Pass-123")});
        sharer = vh::identities::manager().user(created.user->id);
    }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        share::Token::setPepperForTesting(std::vector<uint8_t>(32, 0x57));
        access::clearCachesForTesting();
        const auto vault = ops::vaults::create(superUser, {.name = vh::test::uniqueTag('d'), .type = vault::model::VaultType::Local});
        engine = runtime::Deps::get().storageManager->getEngine(vault->id);
        (void)ops::roles::assignVaultRole(superUser, {.target = subject(), .role = std::string("power_user")});
        sharer = vh::identities::manager().user(sharer->id);
        manager = std::make_shared<share::Manager>();

        for (const auto* dir : {"/films", "/films/extras"}) mkdir(dir);
        write("/films/a.mkv", "first film");
        write("/films/extras/b.mkv", "an extra");
    }
    void TearDown() override {
        if (!skipTests) share::Token::clearPepperForTesting();
    }

    [[nodiscard]] ops::roles::VaultSubject subject() const {
        return {.vault_id = engine->vault->id, .subject = {.type = "user", .id = sharer->id}};
    }

    void mkdir(const std::string& path) const {
        ASSERT_EQ(fs::Filesystem::mkdir({.path = engine->vaultPathToFusePath(path), .engine = engine, .user = superUser}), 0);
    }
    void write(const std::string& path, const std::string& text) const {
        ASSERT_TRUE(fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                                .buffer = {text.begin(), text.end()}, .engine = engine,
                                                .user = superUser, .overwrite = true}));
    }
    [[nodiscard]] uint32_t idOf(const std::string& path) const {
        const auto entry = db::query::fs::Entry::getFSEntryByPath(engine->vault->id, path);
        if (!entry) throw std::runtime_error("no entry at " + path);
        return entry->id;
    }
    // A public link that downloads `path`.
    [[nodiscard]] share::CreateLinkResult createLink(const std::string& path, const std::optional<uint32_t> maxDownloads = {}) const {
        using enum share::Operation;
        share::Link link;
        link.vault_id = engine->vault->id;
        link.root_entry_id = idOf(path);
        link.root_path = path;
        link.target_type = share::TargetType::Directory;
        link.link_type = share::LinkType::Download;
        link.allowed_ops = share::bit(Metadata) | share::bit(List) | share::bit(Download);
        link.name = link.public_label = "For Alex";
        link.max_downloads = maxDownloads;
        return manager->createLink(rbac::Actor::human(sharer), {
            .link = link, .public_role = share::RoleAssignmentRequest{.vault_role_name = "share_download_only"}});
    }

    struct Reply {
        status code{};
        std::string disposition;
        std::string etag;
        std::vector<uint8_t> body{};
    };
    using Headers = std::vector<std::pair<field, std::string>>;

    [[nodiscard]] static model::preview::Response ask(const std::string& token, const Headers& headers = {},
                                                      const verb method = verb::get) {
        request req{method, "/download/link?t=" + token, 11};
        req.set(field::user_agent, "download-test");
        for (const auto& [name, value] : headers) req.set(name, value);
        return Router::route(std::move(req));
    }

    // What the link's address answers a browser that stays for the first `atMost` bytes of the body.
    [[nodiscard]] static Reply open(const std::string& token, const Headers& headers = {},
                                    const uint64_t atMost = std::numeric_limits<uint64_t>::max()) {
        const auto response = ask(token, headers);
        return std::visit([&](const auto& res) {
            Reply out{.code = res.result(), .disposition = std::string(res[field::content_disposition]),
                      .etag = std::string(res[field::etag])};
            if constexpr (requires { res.reader; }) {
                out.body.resize(std::min(res.length, atMost));
                std::size_t done = 0;
                while (done < out.body.size()) {
                    const auto chunk = std::min<std::size_t>(out.body.size() - done, 256 * 1024);
                    const auto n = res.reader->read(res.offset + done, std::span(out.body).subspan(done, chunk));
                    if (n == 0) break;
                    done += n;
                }
                out.body.resize(done);
            }
            return out;
        }, response);
    }

    // The part of the session that asks, before every chunk, whether the download may go on.
    [[nodiscard]] static std::function<bool()> guardOf(const std::string& token) {
        return std::get<model::preview::StreamResponse>(ask(token)).mayContinue;
    }
    static std::string sql(const std::string& statement, const std::string& id) {
        return db::Transactions::exec("test::share", [&](pqxx::work& txn) {
            const auto rows = txn.exec(statement, pqxx::params{id});
            return rows.empty() ? std::string{} : rows[0][0].as<std::string>("");
        });
    }
};

TEST_F(ShareDownloadDbTest, AnInterruptedDownloadGoesOnWhereItStopped) {
    const auto created = createLink("/films", 1);
    const auto whole = open(created.public_token);
    ASSERT_EQ(whole.code, status::ok);
    ASSERT_TRUE(whole.etag.starts_with("\"z")) << whole.etag;

    // curl and Chrome send If-Range, Firefox sends If-Match. Going on is not another download of the one allowed.
    for (const auto validator : {field::if_range, field::if_match}) {
        const auto rest = open(created.public_token, {{field::range, "bytes=100-"}, {validator, whole.etag}});
        ASSERT_EQ(rest.code, status::partial_content);
        EXPECT_EQ(rest.body, std::vector<uint8_t>(whole.body.begin() + 100, whole.body.end()));
    }
    EXPECT_EQ(db::query::share::Link::get(created.link->id)->download_count, 1u);

    const auto head = std::get<model::preview::StreamResponse>(ask(created.public_token, {}, verb::head));
    EXPECT_EQ(head[field::accept_ranges], "bytes");
    EXPECT_EQ(head[field::etag], whole.etag);
    EXPECT_EQ(head.length, whole.body.size());

    // Once anything in it changed, the rest of the old archive is not to be had: all of the new one, or nothing.
    write("/films/a.mkv", "a finer film");
    const auto anew = open(created.public_token, {{field::range, "bytes=100-"}, {field::if_range, whole.etag}});
    EXPECT_EQ(anew.code, status::ok);
    EXPECT_NE(anew.etag, whole.etag);
    EXPECT_EQ(open(created.public_token, {{field::range, "bytes=100-"}, {field::if_match, whole.etag}}).code,
              status::precondition_failed);
}

TEST_F(ShareDownloadDbTest, ARunningDownloadEndsWithItsLink) {
    const auto admin = rbac::Actor::human(sharer);
    const auto created = createLink("/films");
    const auto id = created.link->id;

    // An expiry that passes lets a running download finish.
    const auto running = guardOf(created.public_token);
    ASSERT_TRUE(running && running());
    sql("UPDATE share_link SET expires_at = created_at + interval '1 millisecond' WHERE id = $1", id);
    rbac::bumpPolicyEpoch();
    EXPECT_TRUE(running());
    EXPECT_EQ(open(created.public_token).code, status::not_found);  // but nobody starts another
    sql("UPDATE share_link SET expires_at = NULL WHERE id = $1", id);

    const auto before = config::Registry::get();
    auto off = before;
    off.sharing.enabled = false;
    config::Registry::set(off);
    rbac::bumpPolicyEpoch();
    EXPECT_FALSE(running());
    config::Registry::set(before);
    rbac::bumpPolicyEpoch();

    const auto old = guardOf(created.public_token);
    ASSERT_TRUE(old());
    const auto rotated = manager->rotateLinkToken(admin, id);
    EXPECT_EQ(rotated.link->vault_role_id, manager->getLinkForManagement(admin, id)->vault_role_id);
    EXPECT_TRUE(rotated.link->vault_role_id) << "the answer says who it is for, as the list does";
    EXPECT_FALSE(old());

    const auto last = guardOf(rotated.public_token);
    ASSERT_TRUE(last());
    manager->revokeLink(admin, id);
    EXPECT_FALSE(last());
}

TEST_F(ShareDownloadDbTest, ADownloadKeepsItsVisitorsSessionForADay) {
    const auto created = createLink("/films");
    const auto left = [&] {
        return std::stol(sql("SELECT EXTRACT(EPOCH FROM max(expires_at) - now())::bigint FROM share_session WHERE share_id = $1",
                             created.link->id));
    };
    const auto running = guardOf(created.public_token);
    EXPECT_LE(left(), 3600);
    sql("UPDATE share_link SET expires_at = now() + interval '5 hours' WHERE id = $1", created.link->id);
    ASSERT_TRUE(running());
    EXPECT_NEAR(static_cast<double>(left()), 5 * 3600, 60);  // never past the link itself
    sql("UPDATE share_link SET expires_at = NULL WHERE id = $1", created.link->id);
    const auto again = guardOf(created.public_token);
    ASSERT_TRUE(again());
    EXPECT_NEAR(static_cast<double>(left()), 24 * 3600, 60);
}

// Whether what was given really arrived (share/Transfers.hpp, #673).
class ShareTransferDbTest : public ShareDownloadDbTest {
protected:
    using Transfer = share::Transfer;
    using Tracker = share::transfers::Tracker;
    using Why = model::preview::StreamEnd::Why;

    std::shared_ptr<Tracker> tracker = Tracker::instance();
    std::vector<std::pair<std::string, Transfer::State>> told;

    void SetUp() override {
        ShareDownloadDbTest::SetUp();
        if (IsSkipped()) return;
        tracker->forgetForTesting();
        tracker->setSinkForTesting([this](const Transfer& t) { told.emplace_back(t.name, *t.notice); });
    }
    void TearDown() override {
        tracker->setSinkForTesting({});
        tracker->forgetForTesting();
        ShareDownloadDbTest::TearDown();
    }

    // A visitor who asks for `range` and takes `atMost` bytes of it.
    static std::string take(const std::string& token, const std::string& range = {}, const uint64_t atMost = std::numeric_limits<uint64_t>::max(),
                            const std::optional<Why> end = {}, const std::string& address = "192.0.2.1") {
        Headers headers;
        if (!range.empty()) headers.emplace_back(field::range, "bytes=" + range);
        request req{verb::get, "/download/link?t=" + token, 11};
        req.set(field::user_agent, "download-test");
        req.set("X-Real-IP", address);
        for (const auto& [name, value] : headers) req.set(name, value);
        auto response = Router::route(std::move(req));
        auto* stream = std::get_if<model::preview::StreamResponse>(&response);
        if (!stream || !stream->reader) return "refused";
        std::vector<uint8_t> buffer(static_cast<std::size_t>(std::min(stream->length, atMost)));
        std::size_t done = 0;
        while (done < buffer.size()) {
            done += stream->reader->read(stream->offset + done, std::span(buffer).subspan(done, std::min<std::size_t>(40, buffer.size() - done)));
            if (stream->onSent) stream->onSent(done);
        }
        stream->onFinish({.sent = done, .why = end.value_or(done == stream->length ? Why::Sent : Why::Left)});
        return "sent";
    }
    [[nodiscard]] static uint64_t sizeOf(const std::string& token) {
        return std::get<model::preview::StreamResponse>(ask(token, {}, verb::head)).length;
    }
    [[nodiscard]] Transfer only(const std::string& id) const {
        const auto all = tracker->ofLink(id, 10);
        EXPECT_EQ(all.size(), 1u);
        return all.empty() ? Transfer{} : all.front();
    }
    // Later: as if so much time had gone by without anybody asking.
    void later(const std::chrono::seconds by) const { tracker->tick(Tracker::Clock::now() + by); }
    // The entries about downloads in the audit trail, oldest first: what, how many bytes, and why.
    [[nodiscard]] static std::vector<std::string> trail(const std::string& id) {
        std::vector<std::string> out;
        for (const auto& event : db::query::share::AuditEvent::listForShare(id, {}))
            if (event->event_type.starts_with("share.download"))
                out.insert(out.begin(), event->event_type.substr(15) + " " + std::to_string(event->bytes_transferred.value_or(0)) + " " +
                                            event->error_code.value_or("-"));
        return out;
    }
};

TEST_F(ShareTransferDbTest, OneGo) {
    const auto created = createLink("/films");
    const auto size = sizeOf(created.public_token);
    EXPECT_TRUE(tracker->ofLink(created.link->id, 10).empty());  // a HEAD fetches nothing

    ASSERT_EQ(take(created.public_token), "sent");
    const auto t = only(created.link->id);
    EXPECT_EQ(t.state, Transfer::State::Complete);
    EXPECT_EQ(t.sent.size(), size);
    EXPECT_EQ(t.name, "films.zip");
    EXPECT_EQ(t.resumes, 0u);
    EXPECT_FALSE(t.email);
    later(std::chrono::seconds(0));
    EXPECT_EQ(told, (std::vector<std::pair<std::string, Transfer::State>>{{"films.zip", Transfer::State::Complete}}));
    EXPECT_EQ(trail(created.link->id), (std::vector<std::string>{"http 0 -", "http.complete " + std::to_string(size) + " -"}));

    // The same browser asks once more right away: programs do. It isn't another download, and nobody is told twice.
    ASSERT_EQ(take(created.public_token, {}, 10), "sent");
    later(std::chrono::hours(1));
    EXPECT_EQ(only(created.link->id).state, Transfer::State::Complete);
    EXPECT_EQ(told.size(), 1u);
    const auto summary = tracker->summaries({created.link->id})[created.link->id];
    EXPECT_EQ(summary.complete, 1u);
    ASSERT_TRUE(summary.latest);
    EXPECT_EQ(summary.latest->id, t.id);
}

TEST_F(ShareTransferDbTest, InterruptedAndResumed) {
    const auto created = createLink("/films");
    const auto& id = created.link->id;
    const auto size = sizeOf(created.public_token);
    ASSERT_EQ(take(created.public_token, {}, 100), "sent");
    EXPECT_EQ(only(id).state, Transfer::State::Running);  // it may go on any moment
    later(std::chrono::seconds(31));
    auto t = only(id);
    EXPECT_EQ(t.state, Transfer::State::Interrupted);
    EXPECT_EQ(t.reason, Transfer::Reason::Left);
    EXPECT_EQ(t.sent.size(), 100u);

    // They have less than was sent, and ask for what they lack. It doesn't count twice.
    ASSERT_EQ(take(created.public_token, "80-", 40), "sent");
    t = only(id);
    EXPECT_EQ(t.state, Transfer::State::Running);
    EXPECT_EQ(t.sent.text(), "0-120");
    EXPECT_EQ(t.resumes, 1u);
    ASSERT_EQ(take(created.public_token, "120-"), "sent");
    t = only(id);
    EXPECT_EQ(t.state, Transfer::State::Complete);
    EXPECT_EQ(t.sent.size(), size);
    EXPECT_EQ(t.resumes, 1u);
    EXPECT_EQ(trail(id), (std::vector<std::string>{"http 0 -", "http.interrupted 100 left", "http.resumed 80 -",
                                                  "http.complete " + std::to_string(size) + " -"}));
    EXPECT_EQ(db::query::share::Link::get(id)->download_count, 1u);
}

TEST_F(ShareTransferDbTest, OverSeveralConnections) {
    const auto created = createLink("/films");
    const auto& id = created.link->id;
    const auto last = std::to_string(sizeOf(created.public_token) - 1);
    ASSERT_EQ(take(created.public_token, "100-" + last), "sent");
    EXPECT_NE(only(id).state, Transfer::State::Complete);
    ASSERT_EQ(take(created.public_token, "50-149"), "sent");  // part of it for the second time
    EXPECT_NE(only(id).state, Transfer::State::Complete);
    ASSERT_EQ(take(created.public_token, "0-49"), "sent");
    EXPECT_EQ(only(id).state, Transfer::State::Complete);

    // All of it went out, and the end was never taken: that isn't complete.
    const auto other = createLink("/films/extras");
    ASSERT_EQ(take(other.public_token, {}, std::numeric_limits<uint64_t>::max(), Why::Left), "sent");
    later(std::chrono::seconds(31));
    EXPECT_EQ(only(other.link->id).state, Transfer::State::Interrupted);
}

TEST_F(ShareTransferDbTest, ResumedAfterARestart) {
    const auto created = createLink("/films", 1);
    const auto& id = created.link->id;
    ASSERT_EQ(take(created.public_token, {}, 60), "sent");
    later(std::chrono::seconds(7));  // written down
    ASSERT_EQ(take(created.public_token, "60-", 60), "sent");

    // The server is gone without a word, and what it knew with it. They have 120 bytes, it has 60 on record.
    tracker->forgetForTesting();
    access::clearCachesForTesting();
    tracker->recover();
    auto t = only(id);
    EXPECT_EQ(t.state, Transfer::State::Interrupted);
    EXPECT_EQ(t.reason, Transfer::Reason::ServerStopped);

    // They go on: with the one download the link allows, although this server never saw them.
    ASSERT_EQ(take(created.public_token, "120-"), "sent");
    t = only(id);
    EXPECT_EQ(t.state, Transfer::State::Complete);
    EXPECT_EQ(t.resumes, 1u);
    EXPECT_EQ(db::query::share::Link::get(id)->download_count, 1u);
    EXPECT_EQ(take(created.public_token), "refused");  // from the start would be another one, and going on allowed none
}

// A range that starts later than the first byte goes on with a download, and isn't one more way to get the file again and again.
TEST_F(ShareTransferDbTest, WhatWasSentIsNotHandedOutForever) {
    // How often `range` is answered, half an hour apart, on a link that allows one download and has had it.
    const auto times = [&](const std::string& token, const std::string& range, const uint64_t atMost) {
        for (unsigned n = 0; n < 100; ++n) {
            access::clearCachesForTesting();
            if (take(token, range, atMost) == "refused") return n;
        }
        return 100u;
    };
    constexpr auto all = std::numeric_limits<uint64_t>::max();
    const auto whole = createLink("/films", 1);
    const auto size = sizeOf(whole.public_token);
    ASSERT_EQ(take(whole.public_token), "sent");
    EXPECT_EQ(times(whole.public_token, "1-", all), 10u);  // small: a break may cost all of it more than once
    EXPECT_EQ(only(whole.link->id).state, Transfer::State::Complete);
    EXPECT_EQ(db::query::share::Link::get(whole.link->id)->download_count, 1u);

    // Nor by stopping one byte before the end, nor while another connection is kept open.
    const auto almost = createLink("/films", 1);
    ASSERT_EQ(take(almost.public_token, {}, size - 1), "sent");
    EXPECT_EQ(times(almost.public_token, "1-", size - 2), 10u);
    const auto held = createLink("/films", 1);
    request req{verb::get, "/download/link?t=" + held.public_token, 11};
    req.set(field::user_agent, "download-test");
    req.set("X-Real-IP", "192.0.2.1");
    const auto open = Router::route(std::move(req));
    std::get<model::preview::StreamResponse>(open).onSent(1);
    EXPECT_EQ(times(held.public_token, "1-", all), 11u);  // the first of them brings what nobody had yet
    EXPECT_LE(only(held.link->id).served, 11 * size);

    // The very end can be asked for again, for a day: what a proxy had taken, and they never got.
    const auto ended = createLink("/films", 1);
    ASSERT_EQ(take(ended.public_token), "sent");
    later(std::chrono::seconds(0));
    sql("UPDATE share_transfer SET ended_at = now() - interval '23 hours' WHERE share_id = $1 RETURNING ''", ended.link->id);
    EXPECT_EQ(take(ended.public_token, std::to_string(size - 20) + "-"), "sent");
    later(std::chrono::seconds(0));
    sql("UPDATE share_transfer SET ended_at = now() - interval '25 hours' WHERE share_id = $1 RETURNING ''", ended.link->id);
    EXPECT_EQ(times(ended.public_token, std::to_string(size - 20) + "-", all), 0u);

    // A large one: once more, and no further.
    static_assert(Tracker::freeAgain(300ULL << 30U) == 300ULL << 30U);
    static_assert(Tracker::freeAgain(100ULL << 20U) == 256ULL << 20U);
    static_assert(Tracker::freeAgain(1000) == 10'000);
}

// A bad line: it breaks every few bytes, each time with more on its way than arrived. That is one download to the end.
TEST_F(ShareTransferDbTest, ABadLineGetsThere) {
    const auto created = createLink("/films", 1);
    const auto size = sizeOf(created.public_token);
    ASSERT_EQ(take(created.public_token, {}, 60), "sent");
    for (uint64_t has = 30; has < size; has += 30) {
        later(std::chrono::seconds(31));
        access::clearCachesForTesting();
        ASSERT_EQ(take(created.public_token, std::to_string(has) + "-", 60), "sent") << has << " of " << size;
    }
    EXPECT_EQ(only(created.link->id).state, Transfer::State::Complete);
    EXPECT_EQ(db::query::share::Link::get(created.link->id)->download_count, 1u);
}

TEST_F(ShareTransferDbTest, InterruptedForGood) {
    const auto created = createLink("/films");
    const auto& id = created.link->id;
    ASSERT_EQ(take(created.public_token, {}, 100, Why::Stalled), "sent");
    later(std::chrono::seconds(31));
    EXPECT_TRUE(told.empty());
    const auto age = [&](const std::string& ended) {
        sql("UPDATE share_transfer SET started_at = now() - interval '2 hours', moved_at = now() - interval '" + ended +
            "', ended_at = now() - interval '" + ended + "' WHERE share_id = $1 RETURNING ''", id);
    };
    age("20 minutes");
    later(std::chrono::minutes(2));
    EXPECT_TRUE(told.empty());
    age("40 minutes");
    sql("UPDATE share_link SET notify = false WHERE id = $1 RETURNING ''", id);
    later(std::chrono::minutes(4));
    EXPECT_TRUE(told.empty());  // switched off
    sql("UPDATE share_link SET notify = true WHERE id = $1 RETURNING ''", id);
    later(std::chrono::minutes(6));
    later(std::chrono::minutes(8));
    EXPECT_EQ(told, (std::vector<std::pair<std::string, Transfer::State>>{{"films.zip", Transfer::State::Interrupted}}));  // once
    auto notices = tracker->noticesFor(sharer->id, std::time(nullptr) - 60, 100);
    std::erase_if(notices, [&](const Transfer& t) { return t.share_id != id; });  // other tests', of the same person
    ASSERT_EQ(notices.size(), 1u);
    EXPECT_EQ(notices.front().share_id, id);
    EXPECT_EQ(notices.front().link_name, "For Alex");
    EXPECT_EQ(notices.front().vault_id, engine->vault->id);
    EXPECT_TRUE(tracker->noticesFor(superUser->id, 0, 10).empty());  // somebody else's
    EXPECT_EQ(only(id).reason, Transfer::Reason::Stalled);
}

TEST_F(ShareTransferDbTest, FromAnotherAddress) {
    const auto created = createLink("/films");
    ASSERT_EQ(take(created.public_token, {}, 100), "sent");
    later(std::chrono::seconds(31));
    // At home it broke off, and at work it goes on: one download.
    ASSERT_EQ(take(created.public_token, "100-", std::numeric_limits<uint64_t>::max(), {}, "198.51.100.7"), "sent");
    EXPECT_EQ(only(created.link->id).state, Transfer::State::Complete);
    // Somebody else, from the start: another one.
    ASSERT_EQ(take(created.public_token, {}, 10, {}, "203.0.113.9"), "sent");
    EXPECT_EQ(tracker->ofLink(created.link->id, 10).size(), 2u);
}

// What broke off belongs to whoever had it. Somebody else with the same browser can't take it over by asking from anywhere.
TEST_F(ShareTransferDbTest, NobodyTakesOverWhatIsNotTheirs) {
    constexpr auto all = std::numeric_limits<uint64_t>::max();
    const auto created = createLink("/films", 1);
    const auto& token = created.public_token;
    ASSERT_EQ(take(token, {}, 200), "sent");
    later(std::chrono::seconds(31));
    access::clearCachesForTesting();
    for (const auto* range : {"1-", "50-", "99-", "201-", "250-"})
        EXPECT_EQ(take(token, range, all, {}, "203.0.113.9"), "refused") << range;
    // The one it belongs to goes on, with less than was sent, and breaks off again.
    ASSERT_EQ(take(token, "180-", 40), "sent");
    later(std::chrono::seconds(62));
    access::clearCachesForTesting();
    // From elsewhere, about where it stopped: that is them again.
    ASSERT_EQ(take(token, "190-", all, {}, "198.51.100.7"), "sent");
    const auto t = only(created.link->id);
    EXPECT_EQ(t.state, Transfer::State::Complete);
    EXPECT_EQ(t.resumes, 2u);
    EXPECT_EQ(db::query::share::Link::get(created.link->id)->download_count, 1u);
}

TEST_F(ShareTransferDbTest, EndedWithItsLink) {
    const auto created = createLink("/films");
    ASSERT_EQ(take(created.public_token, {}, 100, Why::Refused), "sent");
    const auto t = only(created.link->id);
    EXPECT_EQ(t.state, Transfer::State::Interrupted);
    EXPECT_EQ(t.reason, Transfer::Reason::LinkClosed);

    // A server that stops says so of what still runs.
    const auto other = createLink("/films/extras");
    ASSERT_EQ(take(other.public_token, {}, 20), "sent");
    tracker->settleAll();
    EXPECT_EQ(only(other.link->id).reason, Transfer::Reason::ServerStopped);
}

// What a download of a large file learned survives a restart of the daemon, sealed.
TEST_F(ShareDownloadDbTest, TheChecksumsOfLargeFilesAreKept) {
    std::string film(storage::ContentChecksums::kPersistBytes + 12'345, '\0');
    for (std::size_t i = 0; i < film.size(); i += 509) film[i] = static_cast<char>(i >> 9U);
    write("/films/long.mkv", film);
    const auto created = createLink("/films");
    const auto file = std::dynamic_pointer_cast<fs::model::File>(
        db::query::fs::Entry::getFSEntryByPath(engine->vault->id, "/films/long.mkv"));
    ASSERT_TRUE(file);

    constexpr uint64_t broken = (40u << 20u) + 1000;
    const auto begun = open(created.public_token, {}, broken);
    ASSERT_EQ(begun.body.size(), broken);
    const auto record = db::query::fs::Cache::getDerivedArtifact(file->id, "zip-crc", "v1");
    ASSERT_TRUE(record);

    auto& checksums = storage::ContentChecksums::instance();
    checksums.clearForTesting();
    EXPECT_EQ(checksums.of(engine, *file)->known(), 10u);  // 40 MiB in blocks of 4

    const auto rest = open(created.public_token, {{field::range, "bytes=" + std::to_string(broken) + "-"},
                                                  {field::if_range, begun.etag}});
    ASSERT_EQ(rest.code, status::partial_content);
    auto joined = begun.body;
    joined.insert(joined.end(), rest.body.begin(), rest.body.end());
    EXPECT_TRUE(joined == open(created.public_token).body);

    checksums.clearForTesting();
    EXPECT_TRUE(checksums.of(engine, *file)->value());
    write("/films/long.mkv", film + "!");  // other content under the same id: nothing of the old is taken for it
    const auto changed = std::dynamic_pointer_cast<fs::model::File>(
        db::query::fs::Entry::getFSEntryByPath(engine->vault->id, "/films/long.mkv"));
    EXPECT_EQ(checksums.of(engine, *changed)->known(), 0u);
}

}
