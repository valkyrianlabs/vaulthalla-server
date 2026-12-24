// vh-test-tier: db-only
// Every test here needs VH_TEST_DB_*, so -Ddb_tests=false builds (CI) leave this file out.
// Packages (design/sharing/packages.md) against a real vault: accounts with real roles, encrypted files, the tables of
// migration 207, the commands of the console and of the recipient's page, and the download, unpacked and compared.
#include "../helpers/contract_model_check.hpp"
#include "../helpers/db_suite.hpp"
#include "../helpers/recovery_local.hpp"
#include "../helpers/zip_check.hpp"
#include "Contract.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "config/Config.hpp"
#include "config/Registry.hpp"
#include "db/query/fs/Entry.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/share/Package.hpp"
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
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/handler/fs/Storage.hpp"
#include "protocols/ws/handler/share/Packages.hpp"
#include "rbac/Actor.hpp"
#include "rbac/PolicyEpoch.hpp"
#include "share/CodeDelivery.hpp"
#include "share/Manager.hpp"
#include "share/Packages.hpp"
#include "share/Token.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "sync/rotation/Runtime.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/FormatConversionService.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

#include <algorithm>
#include <ctime>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <string>
#include <variant>
#include <vector>

namespace vh::test_packages_db {

using namespace vh::protocols::http;
namespace packages = share::packages;
using json = nlohmann::json;
using UserPtr = std::shared_ptr<rbac::identities::User>;
using Contents = std::map<std::string, std::string>;  // archive member -> bytes ("<dir>" for folders)
using Commands = protocols::ws::handler::share::Packages;
using Visitor = protocols::ws::handler::share::PackageVisitor;

struct Outbox final : share::ChallengeCodeSender {
    std::vector<share::ChallengeCodeMessage> sent;
    [[nodiscard]] bool available() const override { return true; }
    void send(const share::ChallengeCodeMessage& message) override { sent.push_back(message); }
};

class PackagesDbTest : public vh::test::db::Suite {
protected:
    inline static UserPtr sender, other;
    std::shared_ptr<storage::Engine> engine;
    config::Config config = config::Registry::get();

    static void SetUpTestSuite() {
        if (!setUpDbSuite("test_packages_db")) return;
        const auto account = [](const std::string& name) {
            return vh::identities::manager().user(ops::users::create(
                superUser, {.name = name, .role = "unprivileged", .password = std::string("Package-Test-Pass-123")}).user->id);
        };
        sender = account("package_sender");
        other = account("package_other");
    }
    static void TearDownTestSuite() { tearDownDbSuite(); }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        share::Token::setPepperForTesting(std::vector<uint8_t>(32, 0x57));
        access::clearCachesForTesting();
        const auto vault = ops::vaults::create(superUser, {.name = vh::test::uniqueTag('p'), .type = vault::model::VaultType::Local});
        engine = runtime::Deps::get().storageManager->getEngine(vault->id);
        giveRole(sender, "power_user");

        for (const auto* dir : {"/films", "/films/extras", "/other"}) mkdir(dir);
        write("/films/a.mkv", "first film");
        write("/films/extras/b.mkv", "an extra");
        write("/other/a.mkv", "another film of that name");
        write("/other/notes.txt", "notes");
        write("/private.txt", "not for anyone");
    }
    void TearDown() override {
        if (skipTests) return;
        config::Registry::set(config);
        Visitor::resetManagerFactoryForTesting();
        share::Token::clearPepperForTesting();
    }

    [[nodiscard]] ops::roles::VaultSubject subject(const UserPtr& user) const {
        return {.vault_id = engine->vault->id, .subject = {.type = "user", .id = user->id}};
    }
    void giveRole(UserPtr& user, const std::string& role) const {
        (void)ops::roles::assignVaultRole(superUser, {.target = subject(user), .role = role});
        user = vh::identities::manager().user(user->id);
    }
    void deny(const std::string& permission, const std::string& pattern) const {
        (void)ops::roles::addVaultRoleOverrides(superUser, {
            .target = subject(sender), .permissions = {.changes = {{permission, false}}}, .pattern = pattern});
        sender = vh::identities::manager().user(sender->id);
    }

    void mkdir(const std::string& path) const {
        ASSERT_EQ(fs::Filesystem::mkdir({.path = engine->vaultPathToFusePath(path), .engine = engine, .user = superUser}), 0);
    }
    void write(const std::string& path, const std::string& text) const {
        ASSERT_TRUE(fs::Filesystem::createFile({.path = path, .fuse_path = engine->vaultPathToFusePath(path),
                                                .buffer = {text.begin(), text.end()}, .engine = engine,
                                                .user = superUser, .overwrite = true}));
    }
    [[nodiscard]] int rename(const std::string& from, const std::string& to,
                             const fs::RenameMode mode = fs::RenameMode::NoReplace) const {
        return fs::Filesystem::rename(engine->vaultPathToFusePath(from), engine->vaultPathToFusePath(to), superUser, engine, mode);
    }
    void remove(const std::string& path) const { fs::Filesystem::remove(engine->vaultPathToFusePath(path), superUser->id); }
    [[nodiscard]] uint32_t idOf(const std::string& path) const {
        const auto entry = db::query::fs::Entry::getFSEntryByPath(engine->vault->id, path);
        if (!entry) throw std::runtime_error("no entry at " + path);
        return entry->id;
    }

    // "+/path" takes it in, "-/path" leaves it out.
    [[nodiscard]] std::vector<share::PackagePick> picks(const std::vector<std::string>& rules) const {
        std::vector<share::PackagePick> out;
        for (const auto& rule : rules) out.push_back({.entry_id = idOf(rule.substr(1)), .include = rule[0] == '+'});
        return out;
    }
    // A package that was sent, and its link's token.
    struct Sent {
        std::string id, token;
    };
    [[nodiscard]] Sent send(const std::vector<std::string>& rules, packages::Changes changes = {}) const {
        if (!changes.name) changes.name = "For Oma";
        changes.picks = picks(rules);
        changes.draft = false;
        const auto package = packages::create(sender, engine->vault->id, changes);
        return {.id = package->link->id, .token = packages::token(sender, package->link->id)};
    }

    struct Reply {
        status code{};
        std::string disposition, etag;
        std::vector<uint8_t> body{};
    };
    using Headers = std::vector<std::pair<field, std::string>>;
    [[nodiscard]] static model::preview::Response ask(const std::string& token, const Headers& headers = {},
                                                      const verb method = verb::get) {
        request req{method, "/download/package?t=" + token, 11};
        req.set(field::user_agent, "package-test");
        for (const auto& [name, value] : headers) req.set(name, value);
        return Router::route(std::move(req));
    }
    [[nodiscard]] static Reply open(const std::string& token, const Headers& headers = {}) {
        return std::visit([&](const auto& res) {
            Reply out{.code = res.result(), .disposition = std::string(res[field::content_disposition]), .etag = std::string(res[field::etag])};
            if constexpr (requires { res.reader; }) {
                out.body.resize(res.length);
                std::size_t done = 0;
                while (done < out.body.size()) {
                    const auto n = res.reader->read(res.offset + done, std::span(out.body).subspan(done));
                    if (n == 0) break;
                    done += n;
                }
                out.body.resize(done);
            }
            return out;
        }, ask(token, headers));
    }
    [[nodiscard]] static status codeOf(const std::string& token) { return open(token).code; }

    // The archive behind the link, read by Python's zipfile.
    [[nodiscard]] static Contents unpacked(const std::string& token) {
        const auto reply = open(token);
        EXPECT_EQ(reply.code, status::ok);
        const auto file = root / "package.zip";
        std::ofstream(file, std::ios::binary | std::ios::trunc)
            .write(reinterpret_cast<const char*>(reply.body.data()), static_cast<std::streamsize>(reply.body.size()));
        const auto listing = vh::test::zip::pythonCheck(file);
        Contents out;
        if (!listing) {
            ADD_FAILURE() << "python3 is needed to unpack the archive";
            return out;
        }
        EXPECT_EQ(listing->badMember, "");
        int status = 0;
        const auto bytes = json::parse(vh::test::zip::runCapture(
            "python3 -Ic \"import sys, json, zipfile; z = zipfile.ZipFile(sys.argv[1]); "
            "print(json.dumps({i.filename: '<dir>' if i.is_dir() else z.read(i).decode() for i in z.infolist()}))\" '" +
            file.string() + "'", status));
        for (const auto& [name, text] : bytes.items()) out[name] = text.get<std::string>();
        return out;
    }

    [[nodiscard]] static std::shared_ptr<protocols::ws::Session> sessionOf(const UserPtr& user) {
        auto session = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
        session->ipAddress = "127.0.0.1";
        session->userAgent = "package-test";
        if (user) {
            session->tokens->refreshToken = std::make_shared<auth::model::RefreshToken>();
            session->setAuthenticatedUser(user);
        }
        return session;
    }
    [[nodiscard]] static json openPage(const std::string& token) { return Visitor::open({{"token", token}}, sessionOf(nullptr)); }

    // Every problem of an answer with what the contract says about it.
    [[nodiscard]] static std::string problemsOf(const std::string& command, const json& answer) {
        vh::test::contract_models::Checker checker;
        for (const auto& usage : contract::ws::commands())
            if (usage.command == command) checker.checkResponse(answer, usage, command);
        std::string out;
        for (const auto& problem : checker.problems()) out += problem + "\n";
        return out;
    }

    static std::string sql(const std::string& statement, const std::string& id) {
        return db::Transactions::exec("test::package", [&](pqxx::work& txn) {
            const auto rows = txn.exec(statement, pqxx::params{id});
            return rows.empty() ? std::string{} : rows[0][0].as<std::string>("");
        });
    }
};

TEST_F(PackagesDbTest, TheDownloadIsWhatWasPicked) {
    const auto sent = send({"+/films", "-/films/extras", "+/other/a.mkv", "+/films/extras/b.mkv", "+/other/notes.txt"});
    EXPECT_NE(open(sent.token).disposition.find("For Oma.zip"), std::string::npos);
    EXPECT_EQ(unpacked(sent.token), (Contents{
        {"films/", "<dir>"}, {"films/a.mkv", "first film"}, {"films/extras/", "<dir>"}, {"films/extras/b.mkv", "an extra"},
        {"a.mkv", "another film of that name"}, {"notes.txt", "notes"}}));

    // One file is sent as it is.
    const auto one = send({"+/other/a.mkv"});
    const auto reply = open(one.token);
    EXPECT_NE(reply.disposition.find("filename=\"a.mkv\""), std::string::npos) << reply.disposition;
    EXPECT_EQ(std::string(reply.body.begin(), reply.body.end()), "another film of that name");
    EXPECT_EQ(openPage(one.token)["package"]["filename"], "a.mkv");
}

TEST_F(PackagesDbTest, WhatWasPackedStaysWhatItIs) {
    const auto sent = send({"+/films", "+/other/a.mkv", "+/other/notes.txt"});
    const Contents before{{"films/", "<dir>"}, {"films/a.mkv", "first film"}, {"films/extras/", "<dir>"},
                          {"films/extras/b.mkv", "an extra"}, {"a.mkv", "another film of that name"}, {"notes.txt", "notes"}};
    ASSERT_EQ(rename("/films", "/movies"), 0);
    ASSERT_EQ(rename("/other/a.mkv", "/movies/extras/c.mkv"), 0);
    write("/movies/new.txt", "put in later");
    EXPECT_EQ(unpacked(sent.token), before);

    // An editor saves by renaming a new file over the old one: the package has the new one.
    write("/other/notes.tmp", "better notes");
    ASSERT_EQ(rename("/other/notes.tmp", "/other/notes.txt", fs::RenameMode::Replace), 0);
    EXPECT_EQ(unpacked(sent.token).at("notes.txt"), "better notes");

    // Deleted, and another file in its place: nobody picked that one.
    remove("/other/notes.txt");
    write("/other/notes.txt", "somebody else's");
    EXPECT_FALSE(unpacked(sent.token).contains("notes.txt"));
    const auto details = packages::get(sender, sent.id);
    EXPECT_EQ(details.missing_paths, std::vector<std::string>{"notes.txt"});
    EXPECT_EQ(packages::list(sender).at(0).missing, 1u);

    // Nothing left: said, not sent as an empty archive.
    remove("/movies");
    EXPECT_EQ(codeOf(sent.token), status::not_found);
    EXPECT_THROW((void)openPage(sent.token), ops::Refused);

    // Packed again, it has what is there now, under the same link.
    (void)packages::update(sender, sent.id, {.picks = picks({"+/other"})});
    EXPECT_EQ(unpacked(sent.token), (Contents{{"other/", "<dir>"}, {"other/notes.txt", "somebody else's"}}));
}

// What its sender is told, in the list and in the package itself.
TEST_F(PackagesDbTest, ItsSenderSeesWhatBecameOfIt) {
    using Paths = std::vector<std::string>;
    const auto sent = send({"+/films", "+/other/notes.txt"});
    const auto deep = send({"+/films/extras/b.mkv"});
    const auto details = [&] { return packages::get(sender, sent.id); };
    // missing, changed, moved
    const auto countsOf = [&](const UserPtr& who, const Sent& which) {
        const auto all = packages::list(who);
        const auto it = std::ranges::find(all, which.id, [](const packages::Overview& one) { return one.package->link->id; });
        return it == all.end() ? std::vector<uint64_t>{} : std::vector<uint64_t>{it->missing, it->changed, it->moved};
    };
    const auto counts = [&](const UserPtr& who) { return countsOf(who, sent); };
    using Counts = std::vector<uint64_t>;
    EXPECT_EQ(counts(sender), (Counts{0, 0, 0}));
    EXPECT_TRUE(details().added_paths.empty());

    // Written in place, with as many bytes as before, and with others.
    write("/films/a.mkv", "other film");
    EXPECT_EQ(counts(sender), (Counts{0, 1, 0}));
    write("/films/extras/b.mkv", "a longer extra");
    EXPECT_EQ(counts(sender), (Counts{0, 2, 0}));
    EXPECT_EQ(details().changed_paths, (Paths{"films/a.mkv", "films/extras/b.mkv"}));
    EXPECT_EQ(unpacked(sent.token).at("films/a.mkv"), "other film") << "what is said to have changed is what they get";

    // A folder on the way renamed, and a file renamed on its own.
    EXPECT_EQ(countsOf(sender, deep), (Counts{0, 1, 0}));
    ASSERT_EQ(rename("/films", "/movies"), 0);
    EXPECT_EQ(counts(sender), (Counts{0, 2, 2}));
    EXPECT_EQ(countsOf(sender, deep), (Counts{0, 1, 1})) << "the folder that was renamed isn't in this one";
    ASSERT_EQ(rename("/other/notes.txt", "/other/read me.txt"), 0);
    auto now = details();
    ASSERT_EQ(now.moved_paths.size(), 3u);
    EXPECT_EQ(now.moved_paths.back().path, "notes.txt");
    EXPECT_EQ(now.moved_paths.back().to, "/other/read me.txt");
    EXPECT_EQ(now.moved_paths.front().to, "/movies/a.mkv");
    // Back where it was, it hasn't moved.
    ASSERT_EQ(rename("/movies", "/films"), 0);
    EXPECT_EQ(counts(sender), (Counts{0, 2, 1}));

    // An editor's save puts a new file under the old name.
    write("/other/notes.tmp", "better notes");
    ASSERT_EQ(rename("/other/notes.tmp", "/other/read me.txt", fs::RenameMode::Replace), 0);
    EXPECT_EQ(counts(sender), (Counts{0, 3, 1}));

    // New in a picked folder: in the vault, not in the package.
    write("/films/new.mkv", "put in later");
    EXPECT_EQ(details().added_paths, Paths{"films/new.mkv"});
    EXPECT_FALSE(unpacked(sent.token).contains("films/new.mkv"));

    // Deleted: said, and no longer among the others.
    remove("/films/extras/b.mkv");
    EXPECT_EQ(counts(sender), (Counts{1, 2, 1}));
    EXPECT_EQ(details().missing_paths, Paths{"films/extras/b.mkv"});

    // A right to read taken away is missing too, in the list as well.
    deny("vault.fs.files.download", "/films/a.mkv");
    EXPECT_EQ(counts(sender), (Counts{2, 1, 1}));
    EXPECT_EQ(details().missing_paths, (Paths{"films/a.mkv", "films/extras/b.mkv"}));

    // Whoever manages the vault's sharing learns that it isn't whole, and nothing about its files.
    EXPECT_EQ(counts(superUser), (Counts{2, 0, 0}));
    const auto others = packages::get(superUser, sent.id);
    EXPECT_EQ(others.missing, 2u);
    EXPECT_TRUE(others.missing_paths.empty() && others.changed_paths.empty() && others.moved_paths.empty() && others.added_paths.empty());

    // Packed again, it is up to date.
    (void)packages::update(sender, sent.id, {.picks = picks({"+/films/new.mkv", "+/other"})});
    EXPECT_EQ(counts(sender), (Counts{0, 0, 0}));
    now = details();
    EXPECT_TRUE(now.changed_paths.empty() && now.moved_paths.empty() && now.missing_paths.empty() && now.added_paths.empty());

    // Over is over: nobody needs to look after it any more.
    remove("/films/new.mkv");
    EXPECT_EQ(counts(sender), (Counts{1, 0, 0}));
    packages::end(sender, sent.id);
    EXPECT_EQ(counts(sender), (Counts{0, 0, 0}));
}

// The same content sealed again is not a change: under a new key, or in the newer format.
TEST_F(PackagesDbTest, SealedAgainIsNotChanged) {
    const auto sent = send({"+/films"});
    const auto generation = [&](const std::string& path) {
        const auto file = db::query::fs::File::getFileByPath(engine->vault->id, path);
        return std::pair(file->encryption_iv, file->encrypted_with_key_version);
    };
    const auto before = generation("/films/a.mkv");
    engine->encryptionManager->prepare_key_rotation();
    const auto deps = std::make_shared<const sync::rotation::Deps>(sync::rotation::runtimeDeps(engine));
    const auto pass = sync::rotation::runPass(sync::rotation::passDeps(engine, deps, [&](const auto& files) {
        return sync::rotation::rotateRange(files, 0, files.size(), *deps);
    }));
    ASSERT_EQ(pass.status, sync::rotation::PassStatus::Finished);
    ASSERT_NE(generation("/films/a.mkv").first, before.first);
    ASSERT_NE(generation("/films/a.mkv").second, before.second);
    EXPECT_TRUE(packages::get(sender, sent.id).changed_paths.empty());

    vh::test_support::recovery_local::makeLegacyGcm(engine, "/films/a.mkv", "first film");
    EXPECT_TRUE(packages::get(sender, sent.id).changed_paths.empty());
    const auto legacy = generation("/films/a.mkv");
    EXPECT_EQ(vault::conversion::convertVault(engine, {.maxBytesPerSecond = 0, .maxCpuPercent = 100}, nullptr, nullptr).files, 1u);
    ASSERT_NE(generation("/films/a.mkv").first, legacy.first);
    EXPECT_TRUE(packages::get(sender, sent.id).changed_paths.empty());
    EXPECT_EQ(unpacked(sent.token).at("films/a.mkv"), "first film");

    write("/films/a.mkv", "other film");
    EXPECT_EQ(packages::get(sender, sent.id).changed_paths, std::vector<std::string>{"films/a.mkv"});
}

TEST_F(PackagesDbTest, ItIsSentByTheRightsOfWhoPackedIt) {
    giveRole(other, "reader");  // reads everything, and hands out nothing
    EXPECT_THROW((void)packages::create(other, engine->vault->id, {.name = "For Oma", .picks = picks({"+/films"})}), ops::Denied);
    const auto sent = send({"+/films"});
    ASSERT_EQ(unpacked(sent.token).size(), 4u);

    // A right to read taken away later counts at once.
    deny("vault.fs.files.download", "/films/extras/**");
    EXPECT_FALSE(unpacked(sent.token).contains("films/extras/b.mkv"));
    EXPECT_EQ(packages::get(sender, sent.id).missing_paths, std::vector<std::string>{"films/extras/b.mkv"});
    EXPECT_THROW((void)send({"+/films"}), ops::Denied);

    // Without any role on the vault there is nothing left to send.
    (void)ops::roles::unassignVaultRole(superUser, subject(sender));
    sender = vh::identities::manager().user(sender->id);
    EXPECT_EQ(codeOf(sent.token), status::not_found);
}

TEST_F(PackagesDbTest, FromDraftToEnd) {
    const auto draft = packages::create(sender, engine->vault->id, {.name = "For Oma", .picks = picks({"+/films"})});
    const auto id = draft->link->id;
    const auto token = packages::token(sender, id);
    const auto state = [&] { return packages::get(sender, id).package->state(std::time(nullptr)); };
    EXPECT_EQ(state(), share::PackageState::Draft);
    EXPECT_EQ(codeOf(token), status::not_found);
    EXPECT_THROW(packages::setPaused(sender, id, false), ops::Conflict);  // a draft is sent, not resumed

    (void)packages::update(sender, id, {.draft = false});
    EXPECT_EQ(state(), share::PackageState::Active);
    const auto running = std::get<model::preview::StreamResponse>(ask(token)).mayContinue;
    ASSERT_TRUE(running && running());

    packages::setPaused(sender, id, true);
    EXPECT_EQ(state(), share::PackageState::Paused);
    EXPECT_FALSE(running());
    EXPECT_EQ(codeOf(token), status::not_found);
    (void)packages::update(sender, id, {.name = "For Oma and Opa", .draft = false});  // saving doesn't resume it
    EXPECT_EQ(state(), share::PackageState::Paused);
    packages::setPaused(sender, id, false);
    EXPECT_EQ(codeOf(token), status::ok);

    // Copying the link gives the same one; replacing it ends the old one.
    EXPECT_EQ(packages::token(sender, id), token);
    const auto replaced = packages::replaceToken(sender, id);
    EXPECT_EQ(codeOf(token), status::not_found);
    EXPECT_EQ(codeOf(replaced), status::ok);
    EXPECT_EQ(packages::token(sender, id), replaced);

    EXPECT_THROW((void)packages::update(sender, id, {.until = std::time(nullptr) - 5}), ops::Invalid);
    (void)packages::update(sender, id, {.until = std::time(nullptr) + 3600});
    sql("UPDATE share_link SET expires_at = created_at + interval '1 millisecond' WHERE id = $1", id);
    rbac::bumpPolicyEpoch();
    EXPECT_EQ(state(), share::PackageState::Expired);
    EXPECT_EQ(codeOf(replaced), status::not_found);
    (void)packages::update(sender, id, {.until = std::optional<std::time_t>{}});
    EXPECT_EQ(codeOf(replaced), status::ok);

    packages::end(sender, id);
    EXPECT_EQ(state(), share::PackageState::Ended);
    EXPECT_EQ(codeOf(replaced), status::not_found);
    EXPECT_THROW((void)packages::update(sender, id, {.until = std::time(nullptr) + 3600}), ops::Conflict);
    packages::remove(sender, id);
    EXPECT_THROW((void)packages::get(sender, id), ops::NotFound);
    EXPECT_EQ(sql("SELECT count(*) FROM share_package_member WHERE share_id = $1", id), "0");
}

TEST_F(PackagesDbTest, OthersSeeOnlyWhatIsTheirs) {
    const auto sent = send({"+/films"}, {.message = "Merry Christmas"});
    EXPECT_THROW((void)packages::get(other, sent.id), ops::NotFound);
    EXPECT_THROW(packages::end(other, sent.id), ops::NotFound);
    EXPECT_THROW((void)packages::token(other, sent.id), ops::NotFound);
    EXPECT_TRUE(packages::list(other).empty());

    // Whoever manages sharing here can put an end to it, and learns neither its link nor what is in it.
    const auto admin = sessionOf(superUser);
    const auto listed = Commands::list({}, admin)["packages"];
    const auto it = std::ranges::find_if(listed, [&](const json& p) { return p["id"] == sent.id; });
    ASSERT_NE(it, listed.end());
    EXPECT_EQ((*it)["mine"], false);
    EXPECT_EQ((*it)["owner"], "package_sender");
    EXPECT_TRUE((*it)["message"].is_null());
    EXPECT_TRUE((*it)["items"].empty());
    EXPECT_THROW((void)packages::token(superUser, sent.id), ops::Denied);
    EXPECT_THROW((void)packages::replaceToken(superUser, sent.id), ops::Denied);
    EXPECT_THROW((void)packages::update(superUser, sent.id, {.picks = picks({"+/private.txt"})}), ops::Denied);
    EXPECT_NO_THROW((void)packages::update(superUser, sent.id, {.until = std::time(nullptr) + 60}));
    packages::setPaused(superUser, sent.id, true);
    EXPECT_THROW(packages::setPaused(superUser, sent.id, false), ops::Denied) << "only its sender lets it go on";
    packages::end(superUser, sent.id);
    EXPECT_EQ(codeOf(sent.token), status::not_found);
}

// Packing takes the right to share, and so does everything later that lets somebody have the files, or have them for longer.
TEST_F(PackagesDbTest, SendingOnTakesTheRightToShareThen) {
    const auto day = std::time(nullptr) + 86400;
    const auto open = send({"+/films"}, {.until = day});
    const auto paused = send({"+/films"});
    packages::setPaused(sender, paused.id, true);
    const auto draft = packages::create(sender, engine->vault->id, {.name = "Later", .picks = picks({"+/films"})});

    giveRole(sender, "reader");
    const auto refused = [&](const std::string& id, const packages::Changes& changes) {
        EXPECT_THROW((void)packages::update(sender, id, changes), ops::Denied);
    };
    refused(draft->link->id, {.draft = false});
    refused(open.id, {.until = day + 60});
    refused(open.id, {.until = std::optional<std::time_t>{}});
    EXPECT_THROW(packages::setPaused(sender, paused.id, false), ops::Denied);
    EXPECT_THROW((void)packages::replaceToken(sender, open.id), ops::Denied);

    // What lets nobody else have them stays theirs to do.
    EXPECT_NO_THROW((void)packages::update(sender, open.id, {.message = "Hello", .until = day - 60}));
    EXPECT_NO_THROW((void)packages::update(sender, draft->link->id, {.message = "Hello"}));
    packages::setPaused(sender, open.id, true);
    packages::end(sender, open.id);
}

// Programs save a file by writing a new one in its place. What was left out must not come in that way.
TEST_F(PackagesDbTest, WhatWasLeftOutStaysOutWhenItIsReplaced) {
    const auto sent = send({"+/films", "-/films/a.mkv"});
    const auto again = [&] {
        packages::Changes changes;
        changes.picks.emplace();
        for (const auto& picked : packages::get(sender, sent.id).picks) changes.picks->push_back(picked.pick);
        (void)packages::update(sender, sent.id, changes);
    };
    const auto left = unpacked(sent.token);

    ASSERT_EQ(rename("/films/a.mkv", "/films/a.mkv~"), 0);  // the old one is kept as a backup
    write("/films/a.mkv", "the next version");
    again();
    EXPECT_EQ(unpacked(sent.token), left) << "neither the new one nor the backup";
    remove("/films/a.mkv");
    remove("/films/a.mkv~");
    write("/films/a.mkv", "written anew");
    again();
    EXPECT_EQ(unpacked(sent.token), left);
    ASSERT_EQ(rename("/films", "/movies"), 0);
    remove("/movies/a.mkv");
    write("/movies/a.mkv", "written anew, in a folder of another name");
    again();
    EXPECT_EQ(unpacked(sent.token).size(), left.size());

    // What was taken in is found again the same way.
    const auto one = send({"+/other/notes.txt"});
    remove("/other/notes.txt");
    write("/other/notes.txt", "new notes");
    const auto picked = packages::get(sender, one.id).picks;
    ASSERT_EQ(picked.size(), 1u);
    EXPECT_EQ(picked[0].entry->id, idOf("/other/notes.txt"));
}

// Saving goes by the package as it is then, not as it was when somebody began to change it.
TEST_F(PackagesDbTest, SavingUndoesNothingSomebodyElseDid) {
    const auto sent = send({"+/films"});
    using Query = db::query::share::Package;
    packages::setPaused(superUser, sent.id, true);
    const auto saved = Query::update(sent.id, [](share::Package& now) {
        EXPECT_TRUE(now.link->isDisabled());
        now.link->name = "Renamed";
    });
    EXPECT_TRUE(saved->link->isDisabled());
    EXPECT_EQ(Query::update("00000000-0000-0000-0000-000000000000", [](share::Package&) { FAIL(); }), nullptr);
    EXPECT_THROW((void)Query::update(sent.id, [](share::Package& now) {
        now.link->name = "Not saved";
        throw ops::Conflict("no");
    }), ops::Conflict);
    EXPECT_EQ(Query::get(sent.id)->link->name, "Renamed");
}

// A draft can lie longer than its package was meant to stay active.
TEST_F(PackagesDbTest, ADraftIsNotSentOverAlready) {
    const auto draft = packages::create(sender, engine->vault->id, {.name = "Old", .until = std::time(nullptr) + 60, .picks = picks({"+/films"})});
    sql("UPDATE share_link SET created_at = CURRENT_TIMESTAMP - interval '2 days', "
        "expires_at = CURRENT_TIMESTAMP - interval '1 day' WHERE id = $1", draft->link->id);
    EXPECT_THROW((void)packages::update(sender, draft->link->id, {.draft = false}), ops::Invalid);
    EXPECT_NO_THROW((void)packages::update(sender, draft->link->id, {.until = std::time(nullptr) + 60, .draft = false}));
}

// The key of a package opens nothing but the package, and the commands for share links don't know it.
TEST_F(PackagesDbTest, APackageIsNoShareLink) {
    const auto sent = send({"+/films"});
    const auto manager = std::make_shared<share::Manager>();
    EXPECT_THROW((void)manager->resolvePublicLink(sent.token), ops::Denied);
    EXPECT_THROW((void)manager->openPublicSession(sent.token), ops::Denied);
    EXPECT_THROW((void)manager->getLinkForManagement(rbac::Actor::human(sender), sent.id), ops::NotFound);
    EXPECT_THROW((void)manager->revokeLink(rbac::Actor::human(sender), sent.id), ops::NotFound);
    EXPECT_THROW((void)manager->rotateLinkToken(rbac::Actor::human(sender), sent.id), ops::NotFound);
    EXPECT_TRUE(manager->listLinksForVault(rbac::Actor::human(superUser), engine->vault->id, {}).empty());
    EXPECT_TRUE(manager->listLinksForUser(rbac::Actor::human(sender), {}).empty());
    request req{verb::get, "/download/link?t=" + sent.token, 11};
    EXPECT_EQ(std::visit([](const auto& res) { return res.result(); }, Router::route(std::move(req))), status::not_found);

    // Nor does a share link open as a package.
    share::Link link;
    link.vault_id = engine->vault->id;
    link.root_entry_id = idOf("/films");
    link.root_path = "/films";
    link.target_type = share::TargetType::Directory;
    link.link_type = share::LinkType::Download;
    link.allowed_ops = share::bit(share::Operation::Metadata) | share::bit(share::Operation::List) | share::bit(share::Operation::Download);
    const auto shared = manager->createLink(rbac::Actor::human(sender), {
        .link = link, .public_role = share::RoleAssignmentRequest{.vault_role_name = "share_download_only"}});
    EXPECT_EQ(codeOf(shared.public_token), status::not_found);
    EXPECT_THROW((void)packages::get(sender, shared.link->id), ops::NotFound);
    EXPECT_ANY_THROW(sql("UPDATE share_link SET allowed_ops = 8 WHERE id = $1 RETURNING id", sent.id));  // the table's own line
}

TEST_F(PackagesDbTest, AnInterruptedDownloadGoesOnAndCountsOnce) {
    const auto sent = send({"+/films", "+/other"});
    const auto whole = open(sent.token);
    ASSERT_EQ(whole.code, status::ok);
    const auto rest = open(sent.token, {{field::range, "bytes=100-"}, {field::if_range, whole.etag}});
    ASSERT_EQ(rest.code, status::partial_content);
    EXPECT_TRUE(std::equal(rest.body.begin(), rest.body.end(), whole.body.begin() + 100, whole.body.end()));
    const auto details = packages::get(sender, sent.id);
    EXPECT_EQ(details.package->link->download_count, 1u);
    EXPECT_TRUE(details.package->last_download_at);

    const auto head = std::get<model::preview::StreamResponse>(ask(sent.token, {}, verb::head));
    EXPECT_EQ(head.length, whole.body.size());
    EXPECT_EQ(head[field::etag], whole.etag);
    EXPECT_EQ(head["X-Robots-Tag"], "noindex, nofollow");
}

TEST_F(PackagesDbTest, OnlyAConfirmedAddressOpensIt) {
    // No email set up: said when somebody wants to send one, with a code the console explains.
    try {
        (void)send({"+/films"}, {.emails = std::vector<std::string>{"oma@example.com"}});
        FAIL() << "a package that nobody could open was sent";
    } catch (const ops::Refused& e) {
        EXPECT_EQ(e.code, share::kShareEmailUnavailableCode);
    }
    EXPECT_EQ(Commands::options({}, sessionOf(sender))["email"], (json{{"available", false}, {"reason", "not_configured"}}));

    auto withEmail = config;
    withEmail.email.enabled = true;
    withEmail.email.provider = config::EmailProviderKind::Resend;
    config::Registry::set(withEmail);
    const auto outbox = std::make_shared<Outbox>();
    Visitor::setManagerFactoryForTesting([&] {
        return std::make_shared<share::Manager>(share::ManagerOptions{.challenge_code_sender = outbox});
    });
    const auto sent = send({"+/films"}, {.emails = std::vector<std::string>{" Oma@Example.com ", "opa@example.com"}});
    const auto visitor = sessionOf(nullptr);

    // Nothing about it is told before, and the link alone downloads nothing.
    EXPECT_EQ(openPage(sent.token), (json{{"status", "email_required"}}));
    EXPECT_EQ(codeOf(sent.token), status::not_found);

    // Somebody it isn't for gets the same answer, and no mail.
    const auto stranger = Visitor::sendCode({{"token", sent.token}, {"email", "stranger@example.com"}}, visitor);
    EXPECT_TRUE(outbox->sent.empty());
    const auto asked = Visitor::sendCode({{"token", sent.token}, {"email", "OMA@example.com"}}, visitor);
    ASSERT_EQ(outbox->sent.size(), 1u);
    EXPECT_EQ(outbox->sent[0].to, "oma@example.com");
    EXPECT_EQ(stranger.size(), asked.size());
    EXPECT_EQ(codeOf(asked["session_token"]), status::not_found);  // asked for, not confirmed

    const auto confirm = [&](const json& challenge, const std::string& code) {
        return Visitor::confirmCode({{"token", sent.token}, {"session_token", challenge["session_token"]},
                                     {"challenge_id", challenge["challenge_id"]}, {"code", code}}, visitor);
    };
    const auto refusal = [&](const json& challenge, const std::string& code) -> std::string {
        try {
            (void)confirm(challenge, code);
            return "";
        } catch (const ops::Refused& e) {
            return e.code;
        }
    };
    const auto wrong = outbox->sent[0].code == "000000" ? "000001" : "000000";
    EXPECT_EQ(refusal(asked, wrong), "package_code_refused");
    EXPECT_EQ(refusal(stranger, wrong), "package_code_refused");

    const auto opened = confirm(asked, outbox->sent[0].code);
    EXPECT_EQ(opened["status"], "ready");
    EXPECT_EQ(opened["package"]["name"], "For Oma");
    const std::string session = asked["session_token"];
    EXPECT_EQ(opened["package"]["download_path"], "/download/package?t=" + session);
    EXPECT_EQ(unpacked(session).size(), 4u);
    // The same browser comes back later; another one starts over.
    EXPECT_EQ(Visitor::open({{"token", sent.token}, {"session_token", session}}, visitor)["status"], "ready");
    EXPECT_EQ(openPage(sent.token)["status"], "email_required");
    // Their session opens this package only.
    const auto second = send({"+/other"}, {.emails = std::vector<std::string>{"oma@example.com"}});
    EXPECT_EQ(Visitor::open({{"token", second.token}, {"session_token", session}}, visitor)["status"], "email_required");

    // Taken off the list, they are out at once.
    (void)packages::update(sender, sent.id, {.emails = std::vector<std::string>{"opa@example.com"}});
    EXPECT_EQ(codeOf(session), status::not_found);
    EXPECT_EQ(Visitor::open({{"token", sent.token}, {"session_token", session}}, visitor)["status"], "email_required");
}

TEST_F(PackagesDbTest, TheRecipientSeesThePackageAndNothingElse) {
    const auto sent = send({"+/films/extras", "+/other/notes.txt"}, {.name = "Christmas 1999", .recipient = "Oma", .sender = "Alex",
                                                                    .message = "Have fun!\nAlex"});
    const auto page = openPage(sent.token);
    EXPECT_EQ(page, (json{
        {"status", "ready"},
        {"package", {{"name", "Christmas 1999"}, {"recipient", "Oma"}, {"sender", "Alex"}, {"message", "Have fun!\nAlex"},
                     {"until", nullptr}, {"files", 2}, {"size_bytes", 13}, {"filename", "Christmas 1999.zip"},
                     {"download_path", "/download/package?t=" + sent.token},
                     {"items", json::array({{{"name", "extras"}, {"type", "directory"}, {"files", 1}, {"size_bytes", 8}},
                                            {{"name", "notes.txt"}, {"type", "file"}, {"files", 1}, {"size_bytes", 5}}})}}}}));
    EXPECT_EQ(packages::get(sender, sent.id).package->link->access_count, 1u);
    for (const std::string bad : {"", "vhs_nonsense", "vhss_nonsense", "x"}) {
        EXPECT_THROW((void)openPage(bad), ops::Refused) << bad;
        EXPECT_EQ(codeOf(bad), status::not_found) << bad;
    }
}

TEST_F(PackagesDbTest, AnyNameAFileCanHaveArrives) {
    const std::string film = "Oma's \"Film\" #1 – 100% & more + less.mkv", trip = "日本 旅行 🎄";
    mkdir("/" + trip);
    write("/" + trip + "/Größe?.txt", "size");
    write("/" + film, "film");
    const auto name = "Für Oma & Opa: 50% \"mehr\" + 🎁 #2/3";
    const auto sent = send({"+/" + trip, "+/" + film}, {.name = name});
    EXPECT_EQ(unpacked(sent.token), (Contents{{trip + "/", "<dir>"}, {trip + "/Größe?.txt", "size"}, {film, "film"}}));
    const auto disposition = open(sent.token).disposition;
    EXPECT_NE(disposition.find("filename*=UTF-8''F%C3%BCr%20Oma%20&%20Opa%3A%2050%25%20%22mehr%22%20+%20%F0%9F%8E%81%20#2-3.zip"), std::string::npos) << disposition;
    EXPECT_EQ(disposition.find('\n'), std::string::npos);
    EXPECT_EQ(openPage(sent.token)["package"]["name"], name);

    const auto one = open(send({"+/" + film}).token);
    EXPECT_NE(one.disposition.find("filename*=UTF-8''Oma%27s%20%22Film%22%20#1%20%E2%80%93%20100%25%20&%20more%20+%20less.mkv"), std::string::npos) << one.disposition;
}

TEST_F(PackagesDbTest, TheConsolesCommandsSpeakTheContract) {
    const auto session = sessionOf(sender);
    const auto check = [](const std::string& command, const json& answer) {
        EXPECT_EQ(problemsOf(command, answer), "") << answer.dump(2);
        return answer;
    };
    check("package.options", Commands::options({}, session));
    auto created = check("package.create", Commands::create(
        {{"vault_id", engine->vault->id}, {"name", "For Oma"}, {"until", "2099-01-31 12:00:00"}, {"recipient", "Oma"},
         {"picks", {{{"entry_id", idOf("/films")}, {"include", true}}, {{"entry_id", idOf("/films/extras")}, {"include", false}}}}},
        session));
    EXPECT_TRUE(created["link"].is_null());
    EXPECT_EQ(created["package"]["state"], "draft");
    const json id{{"id", created["package"]["id"]}};
    const auto updated = check("package.update", Commands::update({{"id", id["id"]}, {"draft", false}, {"until", nullptr}}, session));
    EXPECT_TRUE(updated["package"]["until"].is_null());
    EXPECT_EQ(updated["package"]["recipient"], "Oma");
    const auto link = check("package.link", Commands::link(id, session));
    EXPECT_EQ(link, updated["link"]);
    ASSERT_TRUE(link["url_path"].get<std::string>().starts_with("/gift#vhs_"));

    const auto got = check("package.get", Commands::get(id, session));
    ASSERT_EQ(got["picks"].size(), 2u);
    EXPECT_EQ(got["picks"][0]["path"], "/films");
    EXPECT_EQ(got["picks"][0]["files"], 2);
    EXPECT_EQ(got["picks"][1]["include"], false);
    check("package.list", Commands::list({}, session));
    check("package.public.open", openPage(link["url_path"].get<std::string>().substr(std::string("/gift#").size())));
    check("package.pause", Commands::pause(id, session));
    check("package.resume", Commands::resume(id, session));
    check("package.link.replace", Commands::replaceLink(id, session));
    check("package.end", Commands::end(id, session));
    check("package.delete", Commands::remove(id, session));
    EXPECT_THROW((void)Commands::get(id, session), ops::NotFound);
    EXPECT_THROW((void)Commands::create({{"vault_id", engine->vault->id}, {"name", 5}}, session), ops::Invalid);
    EXPECT_THROW((void)Commands::list({}, sessionOf(nullptr)), ops::Denied);
}

TEST_F(PackagesDbTest, SearchFindsWhatAWalkWouldShow) {
    using protocols::ws::handler::fs::Storage;
    write("/films/100% Ägypten.mkv", "x");
    const auto find = [&](const UserPtr& user, const std::string& query, const uint32_t limit = 100) {
        const auto answer = Storage::search({{"vault_id", engine->vault->id}, {"query", query}, {"limit", limit}}, sessionOf(user));
        EXPECT_EQ(problemsOf("fs.search", answer), "");
        std::vector<std::string> paths;
        for (const auto& entry : answer["entries"]) paths.push_back(entry["path"]);
        return std::pair{paths, answer["more"].get<bool>()};
    };
    using Paths = std::vector<std::string>;
    EXPECT_EQ(find(sender, "MKV a.").first, (Paths{"/films/a.mkv", "/other/a.mkv"}));
    EXPECT_EQ(find(sender, "100% mkv").first, Paths{"/films/100% Ägypten.mkv"});  // no wildcard
    EXPECT_EQ(find(sender, "_").first, Paths{});
    EXPECT_EQ(find(sender, "a.mkv", 1), (std::pair{Paths{"/films/a.mkv"}, true}));
    EXPECT_THROW((void)find(sender, "  "), ops::Invalid);

    deny("vault.fs.directories.list", "/other");
    EXPECT_EQ(find(sender, "a.mkv").first, Paths{"/films/a.mkv"});
    EXPECT_EQ(find(sender, "b.mkv").first, Paths{"/films/extras/b.mkv"});
    deny("vault.fs.directories.list", "/films");
    EXPECT_EQ(find(sender, "b.mkv").first, Paths{}) << "its own folder may be listed, the way to it not";
    EXPECT_EQ(find(other, "a.mkv").first, Paths{});  // no role on this vault
}

}
