// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Downloads through share links against a real vault: accounts with real roles, encrypted files, the share tables, and the
// direct link a recipient opens. A folder's ZIP is continued, ended with its link, and compared byte for byte.
#include "../helpers/db_suite.hpp"
#include "config/Config.hpp"
#include "config/Registry.hpp"
#include "db/query/fs/Cache.hpp"
#include "db/query/fs/Entry.hpp"
#include "db/query/share/Link.hpp"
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
#include "share/Manager.hpp"
#include "share/TargetResolver.hpp"
#include "share/Token.hpp"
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
