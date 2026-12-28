#pragma once

// The account, vault and download helpers of the suites about packages (test_packages_db.cpp, test_package_delivery_db.cpp).
#include "contract_model_check.hpp"
#include "db_suite.hpp"
#include "zip_check.hpp"
#include "Contract.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "config/Config.hpp"
#include "config/Registry.hpp"
#include "db/query/fs/Entry.hpp"
#include "db/query/share/Link.hpp"
#include "db/query/share/Package.hpp"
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
#include "share/Transfers.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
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
        share::transfers::Tracker::instance()->forgetForTesting();  // every suite's numbers start over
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

}
