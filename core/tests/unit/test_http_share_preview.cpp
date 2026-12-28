#include "../helpers/share_fakes.hpp"
#include "../helpers/temp_dir.hpp"
#include "fs/model/Directory.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "auth/session/Issuer.hpp"
#include "auth/session/Manager.hpp"
#include "config/Registry.hpp"
#include "rbac/identities/User.hpp"
#include "protocols/http/Access.hpp"
#include "protocols/http/AccessHooks.hpp"
#include "rbac/PolicyEpoch.hpp"
#include "share/EmailChallenge.hpp"
#include "protocols/http/Router.hpp"
#include "protocols/http/handler/Archive.hpp"
#include "protocols/ws/Session.hpp"
#include "runtime/Deps.hpp"
#include "share/Manager.hpp"
#include "share/TargetResolver.hpp"
#include "share/Token.hpp"
#include "stats/model/CacheStats.hpp"
#include "storage/Engine.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/model/Vault.hpp"
#include "protocols/ws/Router.hpp"

#include "../helpers/zip_check.hpp"

#include <gtest/gtest.h>
#include <paths.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#include <variant>

namespace vh::protocols::http::test_share_preview {
using vh::test::shares::FakeAuthorizer;
using vh::test::shares::FakeEntryProvider;
using vh::test::shares::FakeStore;
using vh::test::shares::kNow;

constexpr uint32_t kVaultId = 42;
constexpr uint32_t kRootEntryId = 10;

std::vector<uint8_t> tinyPng() {
    return {
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
        0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x04, 0x00, 0x00, 0x00, 0xb5, 0x1c, 0x0c,
        0x02, 0x00, 0x00, 0x00, 0x0b, 0x49, 0x44, 0x41,
        0x54, 0x78, 0xda, 0x63, 0xfc, 0xff, 0x1f, 0x00,
        0x03, 0x03, 0x02, 0x00, 0xef, 0xbf, 0xa7, 0xdb,
        0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44,
        0xae, 0x42, 0x60, 0x82
    };
}

std::vector<uint8_t> tinyWebp() {
    return {
        0x52, 0x49, 0x46, 0x46, 0x22, 0x00, 0x00, 0x00,
        0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20,
        0x16, 0x00, 0x00, 0x00, 0x30, 0x01, 0x00, 0x9d,
        0x01, 0x2a, 0x01, 0x00, 0x01, 0x00, 0x0e, 0xc0,
        0xfe, 0x25, 0xa4, 0x00, 0x03, 0x70, 0x00, 0x00,
        0x00, 0x00
    };
}

std::string svgBody() {
    return R"(<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16" fill="#0891b2"/></svg>)";
}


class HttpSharePreviewTest : public ::testing::Test {
protected:
    std::shared_ptr<FakeStore> store;
    std::shared_ptr<FakeEntryProvider> provider;
    std::shared_ptr<vh::share::Manager> manager;
    std::shared_ptr<vh::storage::Engine> engine;
    std::shared_ptr<vh::fs::model::File> file;
    std::shared_ptr<vh::auth::session::Manager> oldSessionManager;
    std::shared_ptr<vh::stats::model::CacheStats> oldHttpCacheStats;
    vh::share::GeneratedToken sessionToken;
    std::filesystem::path oldBackingPath;
    std::filesystem::path oldMountPath;
    std::filesystem::path testRoot;
    unsigned previewSize{128};

    void SetUp() override {
        vh::share::Token::setPepperForTesting(std::vector<uint8_t>(32, 7));
        oldHttpCacheStats = vh::runtime::Deps::get().httpCacheStats;
        vh::runtime::Deps::get().httpCacheStats = std::make_shared<vh::stats::model::CacheStats>();
        oldSessionManager = vh::runtime::Deps::get().sessionManager;
        vh::runtime::Deps::get().sessionManager = std::make_shared<vh::auth::session::Manager>();
        vh::auth::session::Issuer::setJwtSecretForTesting("http-share-preview-test-secret");
        oldBackingPath = vh::paths::backingPath;
        oldMountPath = vh::paths::mountPath;
        testRoot = vh::test::uniqueTempRoot("vh_http_share_preview_unit");
        std::filesystem::remove_all(testRoot);
        vh::paths::backingPath = testRoot / "backing";
        vh::paths::mountPath = testRoot / "mount";
        std::filesystem::create_directories(vh::paths::backingPath);
        std::filesystem::create_directories(vh::paths::mountPath);
        const auto& configuredSizes = vh::config::Registry::get().caching.thumbnails.sizes;
        if (!configuredSizes.empty()) previewSize = configuredSizes.front();

        store = std::make_shared<FakeStore>();
        provider = std::make_shared<FakeEntryProvider>();
        auto options = vh::share::ManagerOptions{.clock = [] { return kNow; }};
        manager = std::make_shared<vh::share::Manager>(store, std::make_shared<FakeAuthorizer>(), options);

        auto vault = std::make_shared<vh::vault::model::Vault>();
        vault->id = kVaultId;
        vault->mount_point = "http-share-preview-test";
        engine = std::make_shared<vh::storage::Engine>();
        engine->vault = vault;
        engine->paths = std::make_shared<vh::fs::model::Path>("http-share-preview-test", "http-share-preview-test");

        auto root = std::make_shared<vh::fs::model::Directory>();
        root->id = kRootEntryId;
        root->name = "shared";
        root->vault_id = static_cast<int32_t>(kVaultId);
        root->path = "/shared";

        file = std::make_shared<vh::fs::model::File>();
        file->id = 11;
        file->parent_id = static_cast<int32_t>(kRootEntryId);
        file->name = "report.jpg";
        file->base32_alias = "report-alias";
        file->vault_id = static_cast<int32_t>(kVaultId);
        file->path = "/shared/report.jpg";
        file->mime_type = "image/jpeg";
        file->backing_path = testRoot / "backing" / "report.jpg";
        std::filesystem::create_directories(file->backing_path.parent_path());
        {
            const auto png = tinyPng();  // stb decodes it whatever the stored MIME says
            std::ofstream(file->backing_path, std::ios::binary)
                .write(reinterpret_cast<const char*>(png.data()), static_cast<std::streamsize>(png.size()));
            file->size_bytes = png.size();
        }

        provider->add(root);
        provider->add(file);

    }

    void TearDown() override {
        Router::resetPreviewSessionResolverForTesting();
        Router::resetSharePreviewManagerFactoryForTesting();
        Router::resetSharePreviewResolverFactoryForTesting();
        Router::resetPreviewEngineResolverForTesting();
        vh::share::Token::clearPepperForTesting();
        if (engine && engine->paths)
            std::filesystem::remove_all(engine->paths->thumbnailRoot / file->base32_alias);
        vh::runtime::Deps::get().httpCacheStats = oldHttpCacheStats;
        vh::runtime::Deps::get().sessionManager = oldSessionManager;
        vh::auth::session::Issuer::clearJwtSecretForTesting();
        vh::paths::backingPath = oldBackingPath;
        vh::paths::mountPath = oldMountPath;
        std::filesystem::remove_all(testRoot);
    }

    void installSharePreviewHooks(const std::shared_ptr<vh::protocols::ws::Session>& session) {
        Router::setPreviewSessionResolverForTesting([session](const request&) { return session; });
        installSharePreviewDependencies();
    }

    void installSharePreviewDependencies() {
        Router::setSharePreviewManagerFactoryForTesting([manager = manager] { return manager; });
        Router::setSharePreviewResolverFactoryForTesting([provider = provider] {
            return std::make_shared<vh::share::TargetResolver>(provider);
        });
        Router::setPreviewEngineResolverForTesting([engine = engine](const uint32_t vaultId) {
            return vaultId == kVaultId ? engine : nullptr;
        });
    }

    std::shared_ptr<vh::protocols::ws::Session> readySession(const uint32_t allowedOps) {
        auto link = std::make_shared<vh::share::Link>();
        link->id = "share-1";
        link->vault_id = kVaultId;
        link->root_entry_id = kRootEntryId;
        link->root_path = "/shared";
        link->target_type = vh::share::TargetType::Directory;
        link->link_type = vh::share::LinkType::Access;
        link->access_mode = vh::share::AccessMode::Public;
        link->allowed_ops = allowedOps;
        link->created_at = kNow;
        link->updated_at = kNow;
        store->createLink(link);
        auto role = std::make_shared<vh::rbac::role::Vault>(vh::rbac::role::Vault::Reader());
        role->id = 2;
        role->assign(2, "public", link->vault_id);
        store->upsertVaultRoleForShare(link->id, link->vault_id, role);

        sessionToken = vh::share::Token::generate(vh::share::TokenKind::ShareSession);
        auto shareSession = std::make_shared<vh::share::Session>();
        shareSession->id = "share-session-1";
        shareSession->share_id = link->id;
        shareSession->session_token_lookup_id = sessionToken.lookup_id;
        shareSession->session_token_hash = sessionToken.hash;
        shareSession->created_at = kNow;
        shareSession->last_seen_at = kNow;
        shareSession->expires_at = kNow + 3600;
        store->createSession(shareSession);

        auto principal = std::make_shared<vh::share::Principal>();
        principal->share_id = link->id;
        principal->share_session_id = shareSession->id;
        principal->vault_id = kVaultId;
        principal->root_entry_id = kRootEntryId;
        principal->root_path = "/shared";
        principal->grant = link->grant();
        principal->expires_at = kNow + 3600;
        principal->scoped_vault_role = role;

        auto session = std::make_shared<vh::protocols::ws::Session>(std::make_shared<vh::protocols::ws::Router>());
        session->ipAddress = "127.0.0.1";
        session->userAgent = "http-share-preview-test";
        session->setSharePrincipal(principal, sessionToken.raw);
        return session;
    }

    std::string issueShareRefresh(const std::shared_ptr<vh::protocols::ws::Session>& session) {
        vh::runtime::Deps::get().sessionManager->rotateShareRefreshToken(session);
        return session->tokens->shareRefreshToken->rawToken;
    }

    std::string issueHumanRefresh(const std::shared_ptr<vh::protocols::ws::Session>& session) {
        vh::runtime::Deps::get().sessionManager->rotateRefreshToken(session);
        return session->tokens->refreshToken->rawToken;
    }

    std::shared_ptr<vh::fs::model::File> addSvgFile() {
        auto svg = std::make_shared<vh::fs::model::File>();
        svg->id = 13;
        svg->parent_id = static_cast<int32_t>(kRootEntryId);
        svg->name = "vector.svg";
        svg->base32_alias = "vector-alias";
        svg->vault_id = static_cast<int32_t>(kVaultId);
        svg->path = "/shared/vector.svg";
        svg->mime_type = "image/svg+xml";
        svg->size_bytes = svgBody().size();
        svg->backing_path = testRoot / "backing" / "vector.svg";
        std::filesystem::create_directories(svg->backing_path.parent_path());
        std::ofstream(svg->backing_path, std::ios::binary) << svgBody();

        provider->add(svg);
        return svg;
    }

    std::shared_ptr<vh::fs::model::File> addWebpFile() {
        auto webp = std::make_shared<vh::fs::model::File>();
        webp->id = 14;
        webp->parent_id = static_cast<int32_t>(kRootEntryId);
        webp->name = "picture.webp";
        webp->base32_alias = "webp-alias";
        webp->vault_id = static_cast<int32_t>(kVaultId);
        webp->path = "/shared/picture.webp";
        webp->mime_type = "image/webp";
        webp->size_bytes = tinyWebp().size();
        webp->backing_path = testRoot / "backing" / "picture.webp";
        std::filesystem::create_directories(webp->backing_path.parent_path());
        const auto payload = tinyWebp();
        std::ofstream out(webp->backing_path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(payload.data()), static_cast<std::streamsize>(payload.size()));

        provider->add(webp);
        return webp;
    }
};

request previewRequest(const std::string& target) {
    request req{verb::get, target, 11};
    return req;
}

request previewBatchRequest(const nlohmann::json& body) {
    request req{verb::post, "/preview/batch?share=1", 11};
    req.set(field::content_type, "application/json");
    req.body() = body.dump();
    req.prepare_payload();
    return req;
}

status responseStatus(const vh::protocols::http::model::preview::Response& response) {
    return std::visit([](const auto& res) { return res.result(); }, response);
}

std::string stringBody(const vh::protocols::http::model::preview::Response& response) {
    if (const auto* res = std::get_if<string_response>(&response)) return res->body();
    return {};
}

// The bytes a client would receive: buffered bodies as-is, streamed bodies drained from their reader.
std::vector<uint8_t> vectorBodyBytes(const vh::protocols::http::model::preview::Response& response) {
    if (const auto* res = std::get_if<vector_response>(&response)) return res->body();
    if (const auto* stream = std::get_if<vh::protocols::http::model::preview::StreamResponse>(&response)) {
        if (!stream->reader || stream->headOnly) return {};
        std::vector<uint8_t> out(static_cast<std::size_t>(stream->length));
        std::size_t done = 0;
        while (done < out.size()) {
            const auto n = stream->reader->read(stream->offset + done, std::span<uint8_t>(out.data() + done, out.size() - done));
            if (n == 0) break;
            done += n;
        }
        out.resize(done);
        return out;
    }
    return {};
}

std::string vectorBody(const vh::protocols::http::model::preview::Response& response) {
    const auto bytes = vectorBodyBytes(response);
    return {bytes.begin(), bytes.end()};
}

bool isJpeg(const vh::protocols::http::model::preview::Response& response) {
    const auto bytes = vectorBodyBytes(response);
    return bytes.size() > 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF;
}

std::string responseHeader(
    const vh::protocols::http::model::preview::Response& response,
    const field header
) {
    return std::visit([header](const auto& res) -> std::string {
        const auto it = res.find(header);
        return it == res.end() ? std::string{} : std::string(it->value());
    }, response);
}

std::string responseHeader(
    const vh::protocols::http::model::preview::Response& response,
    const std::string& header
) {
    return std::visit([&header](const auto& res) -> std::string {
        const auto it = res.find(header);
        return it == res.end() ? std::string{} : std::string(it->value());
    }, response);
}

TEST_F(HttpSharePreviewTest, RejectsMissingSessionCookie) {
    Router::setPreviewSessionResolverForTesting([](const request&) -> std::shared_ptr<vh::protocols::ws::Session> {
        throw std::runtime_error("missing session");
    });

    auto response = Router::handlePreview(previewRequest("/preview?share=1&path=%2Freport.jpg&size=128"));

    EXPECT_EQ(status::unauthorized, responseStatus(response));
    EXPECT_NE(std::string::npos, stringBody(response).find("missing session"));
}

TEST_F(HttpSharePreviewTest, SharePreviewReadsShareRefreshCookieAndIgnoresHumanRefreshCookie) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    std::string shareRefresh;
    try {
        shareRefresh = issueShareRefresh(session);
    } catch (const std::exception& ex) {
        GTEST_SKIP() << "JWT secret store unavailable: " << ex.what();
    }
    installSharePreviewDependencies();

    auto req = previewRequest("/preview?share=1&path=%2Freport.jpg&size=" + std::to_string(previewSize));
    req.set(field::cookie, "refresh=not-a-share-token; share_refresh=" + shareRefresh);

    auto response = Router::handlePreview(std::move(req));

    EXPECT_EQ(status::ok, responseStatus(response));
    EXPECT_TRUE(isJpeg(response));
    EXPECT_FALSE(session->user);
}

TEST_F(HttpSharePreviewTest, SharePreviewRejectsMissingShareRefreshCookie) {
    auto response = Router::handlePreview(previewRequest("/preview?share=1&path=%2Freport.jpg&size=128"));

    EXPECT_EQ(status::unauthorized, responseStatus(response));
    EXPECT_NE(std::string::npos, stringBody(response).find("Share refresh token not set"));
}

TEST_F(HttpSharePreviewTest, SharePreviewRejectsPendingShareRefreshSession) {
    auto session = std::make_shared<vh::protocols::ws::Session>(std::make_shared<vh::protocols::ws::Router>());
    session->ipAddress = "127.0.0.1";
    session->userAgent = "http-share-preview-test";
    session->setPendingShareSession("share-session-1", "vhss_pending");
    std::string shareRefresh;
    try {
        shareRefresh = issueShareRefresh(session);
    } catch (const std::exception& ex) {
        GTEST_SKIP() << "JWT secret store unavailable: " << ex.what();
    }

    auto req = previewRequest("/preview?share=1&path=%2Freport.jpg&size=128");
    req.set(field::cookie, "share_refresh=" + shareRefresh);

    auto response = Router::handlePreview(std::move(req));

    EXPECT_EQ(status::unauthorized, responseStatus(response));
    EXPECT_FALSE(session->user);
}

TEST_F(HttpSharePreviewTest, SharePreviewDoesNotAcceptHumanRefreshCookie) {
    auto session = std::make_shared<vh::protocols::ws::Session>(std::make_shared<vh::protocols::ws::Router>());
    session->ipAddress = "127.0.0.1";
    session->userAgent = "http-share-preview-test";
    vh::rbac::identities::UserState userState;
    userState.name = "preview-human";
    auto user = vh::rbac::identities::User::detached(9, std::move(userState));

    std::string humanRefresh;
    try {
        humanRefresh = issueHumanRefresh(session);
        session->setAuthenticatedUser(user);
        vh::runtime::Deps::get().sessionManager->cache(session);
    } catch (const std::exception& ex) {
        GTEST_SKIP() << "JWT secret store unavailable: " << ex.what();
    }

    auto req = previewRequest("/preview?share=1&path=%2Freport.jpg&size=128");
    req.set(field::cookie, "refresh=" + humanRefresh);

    auto response = Router::handlePreview(std::move(req));

    EXPECT_EQ(status::unauthorized, responseStatus(response));
    EXPECT_NE(std::string::npos, stringBody(response).find("Share refresh token not set"));
}

TEST_F(HttpSharePreviewTest, NonSharePreviewDoesNotAcceptShareRefreshCookie) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    std::string shareRefresh;
    try {
        shareRefresh = issueShareRefresh(session);
    } catch (const std::exception& ex) {
        GTEST_SKIP() << "JWT secret store unavailable: " << ex.what();
    }

    auto req = previewRequest("/preview?vault_id=42&path=%2Fshared%2Freport.jpg&size=128");
    req.set(field::cookie, "share_refresh=" + shareRefresh);

    auto response = Router::handlePreview(std::move(req));

    EXPECT_EQ(status::unauthorized, responseStatus(response));
    EXPECT_NE(std::string::npos, stringBody(response).find("Refresh token not set"));
}

TEST_F(HttpSharePreviewTest, RejectsPendingShareSession) {
    auto session = std::make_shared<vh::protocols::ws::Session>(std::make_shared<vh::protocols::ws::Router>());
    session->setPendingShareSession("share-session-1", "vhss_pending");
    installSharePreviewHooks(session);

    auto response = Router::handlePreview(previewRequest("/preview?share=1&path=%2Freport.jpg&size=128"));

    EXPECT_EQ(status::unauthorized, responseStatus(response));
    EXPECT_FALSE(session->user);
}

TEST_F(HttpSharePreviewTest, AllowsReadyShareSessionWithPreviewGrant) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);

    auto response = Router::handlePreview(previewRequest(
        "/preview?share=1&path=%2Freport.jpg&size=" + std::to_string(previewSize)));

    EXPECT_EQ(status::ok, responseStatus(response));
    EXPECT_TRUE(isJpeg(response));
    EXPECT_FALSE(session->user);
    ASSERT_TRUE(session->sharePrincipal());
    EXPECT_TRUE(session->sharePrincipal()->scoped_vault_role);
    ASSERT_FALSE(store->audits.empty());
    EXPECT_TRUE(std::ranges::any_of(store->audits, [](const auto& audit) {
        return audit && audit->event_type == "share.preview.http";
    }));
}

// sharing.* (#164): the HTTP lanes refuse a ready share session once sharing, or its kind of link, is turned off,
// even with the principal already cached for the lane.
TEST_F(HttpSharePreviewTest, RefusesReadyShareSessionWhileSharingOrItsKindIsOff) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);
    const auto url = "/preview?share=1&path=%2Freport.jpg&size=" + std::to_string(previewSize);
    ASSERT_EQ(status::ok, responseStatus(Router::handlePreview(previewRequest(url))));

    const auto previous = vh::config::Registry::get();
    struct Restore {
        const vh::config::Config& cfg;
        ~Restore() { vh::config::Registry::set(cfg); }
    } restore{previous};

    auto cfg = previous;
    cfg.sharing.enable_anonymous = false;
    vh::config::Registry::set(cfg);
    auto response = Router::handlePreview(previewRequest(url));
    EXPECT_EQ(status::forbidden, responseStatus(response));
    EXPECT_NE(std::string::npos, stringBody(response).find("Anonymous share links are disabled"));

    cfg.sharing.enable_anonymous = true;
    cfg.sharing.enabled = false;
    vh::config::Registry::set(cfg);
    response = Router::handleDownload(previewRequest("/download?share=1&path=%2Freport.jpg"));
    EXPECT_EQ(status::forbidden, responseStatus(response));
    EXPECT_NE(std::string::npos, stringBody(response).find("Sharing is disabled"));

    vh::config::Registry::set(previous);
    EXPECT_EQ(status::ok, responseStatus(Router::handlePreview(previewRequest(url))));
}

TEST_F(HttpSharePreviewTest, SharePreviewRefusesSvgOriginals) {
    // D9: an SVG is original bytes, not a lossy render. A preview-only link must not receive it through /preview.
    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);
    addSvgFile();

    auto response = Router::handlePreview(previewRequest(
        "/preview?share=1&path=%2Fvector.svg&size=" + std::to_string(previewSize)));

    EXPECT_EQ(status::unsupported_media_type, responseStatus(response));
    EXPECT_TRUE(vectorBody(response).empty());
}

TEST_F(HttpSharePreviewTest, ShareContentDeniesOriginalsToPreviewOnlyLinks) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);
    addSvgFile();

    auto response = Router::handleDownload(previewRequest("/download/content?share=1&path=%2Fvector.svg"));
    EXPECT_EQ(status::forbidden, responseStatus(response));
    EXPECT_TRUE(vectorBody(response).empty());
}

TEST_F(HttpSharePreviewTest, ShareContentServesSvgInlineWithSandboxCspToDownloadLinks) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Download));
    installSharePreviewHooks(session);
    addSvgFile();

    auto response = Router::handleDownload(previewRequest("/download/content?share=1&path=%2Fvector.svg"));

    EXPECT_EQ(status::ok, responseStatus(response));
    EXPECT_EQ(svgBody(), vectorBody(response));
    EXPECT_EQ("image/svg+xml", responseHeader(response, field::content_type));
    EXPECT_EQ("nosniff", responseHeader(response, "X-Content-Type-Options"));
    EXPECT_NE(std::string::npos, responseHeader(response, "Content-Security-Policy").find("sandbox"));
    EXPECT_EQ("no", responseHeader(response, "X-Accel-Buffering"));
    EXPECT_EQ(0u, responseHeader(response, field::content_disposition).find("inline"));
}

// #327: share recipients address files by entry id too. The id resolves through the share provider and the link's
// scope check, and a file outside the shared folder answers like an unknown id.
TEST_F(HttpSharePreviewTest, ShareContentByEntryIdStaysInsideTheShare) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Download));
    installSharePreviewHooks(session);
    const auto svg = addSvgFile();

    auto response = Router::handleDownload(previewRequest("/download/content?share=1&entry=" + std::to_string(svg->id)));
    EXPECT_EQ(status::ok, responseStatus(response));
    EXPECT_EQ(svgBody(), vectorBody(response));

    auto outside = std::make_shared<vh::fs::model::File>(*svg);
    outside->id = 77;
    outside->parent_id = std::nullopt;
    outside->path = "/private/vector.svg";
    provider->add(outside);
    // Outside the share, and unknown: the same answer, so ids elsewhere in the vault can't be probed.
    EXPECT_EQ(status::not_found, responseStatus(Router::handleDownload(previewRequest("/download/content?share=1&entry=77"))));
    EXPECT_EQ(status::not_found, responseStatus(Router::handleDownload(previewRequest("/download/content?share=1&entry=4242"))));
    EXPECT_EQ(status::bad_request, responseStatus(Router::handleDownload(
        previewRequest("/download/content?share=1&entry=13&path=%2Fvector.svg"))));
}

TEST_F(HttpSharePreviewTest, SharePreviewRefusesWebpOriginals) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);
    addWebpFile();

    auto response = Router::handlePreview(previewRequest(
        "/preview?share=1&path=%2Fpicture.webp&size=" + std::to_string(previewSize)));
    EXPECT_EQ(status::unsupported_media_type, responseStatus(response));

    auto content = Router::handleDownload(previewRequest("/download/content?share=1&path=%2Fpicture.webp"));
    EXPECT_EQ(status::forbidden, responseStatus(content));
}

TEST_F(HttpSharePreviewTest, ShareContentServesWebpToDownloadLinks) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Download));
    installSharePreviewHooks(session);
    addWebpFile();

    auto response = Router::handleDownload(previewRequest("/download/content?share=1&path=%2Fpicture.webp"));
    EXPECT_EQ(status::ok, responseStatus(response));
    EXPECT_EQ(tinyWebp(), vectorBodyBytes(response));
    EXPECT_EQ("image/webp", responseHeader(response, field::content_type));
}

TEST_F(HttpSharePreviewTest, SharePreviewBatchReportsReadyUnsupportedAndMissingItems) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);

    auto unsupported = std::make_shared<vh::fs::model::File>();
    unsupported->id = 12;
    unsupported->parent_id = static_cast<int32_t>(kRootEntryId);
    unsupported->name = "readme.txt";
    unsupported->base32_alias = "readme-alias";
    unsupported->vault_id = static_cast<int32_t>(kVaultId);
    unsupported->path = "/shared/readme.txt";
    unsupported->mime_type = "text/plain";
    provider->add(unsupported);

    auto response = Router::handlePreviewBatch(previewBatchRequest({
        {"size", previewSize},
        {"items", nlohmann::json::array({
            {{"key", "ready"}, {"path", "/report.jpg"}},
            {{"key", "unsupported"}, {"path", "/readme.txt"}},
            {{"key", "missing"}, {"path", "/missing.jpg"}}
        })}
    }));

    ASSERT_EQ(status::ok, responseStatus(response));
    const auto body = nlohmann::json::parse(stringBody(response));
    ASSERT_EQ(3u, body.at("items").size());
    EXPECT_EQ("queued", body.at("items").at(0).at("status"));  // renderable, not cached yet
    EXPECT_FALSE(body.at("items").at(0).contains("url"));
    EXPECT_EQ("unsupported", body.at("items").at(1).at("status"));
    EXPECT_EQ("missing", body.at("items").at(2).at("status"));
}

TEST_F(HttpSharePreviewTest, SharePreviewBatchNeverOffersSvgOrWebpOriginals) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);
    addSvgFile();
    addWebpFile();

    auto response = Router::handlePreviewBatch(previewBatchRequest({
        {"size", previewSize},
        {"items", nlohmann::json::array({{{"key", "svg"}, {"path", "/vector.svg"}}, {{"key", "webp"}, {"path", "/picture.webp"}}})}
    }));

    ASSERT_EQ(status::ok, responseStatus(response));
    const auto body = nlohmann::json::parse(stringBody(response));
    ASSERT_EQ(2u, body.at("items").size());
    for (const auto& item : body.at("items")) {
        EXPECT_EQ("unsupported", item.at("status"));
        EXPECT_FALSE(item.contains("url"));
    }
}

TEST_F(HttpSharePreviewTest, SharePreviewBatchNormalizesSmallRequestedSizeToConfiguredCacheSize) {
    if (vh::config::Registry::get().caching.thumbnails.sizes.empty())
        GTEST_SKIP() << "No configured thumbnail sizes";

    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);

    auto response = Router::handlePreviewBatch(previewBatchRequest({
        {"size", 64},
        {"items", nlohmann::json::array({{{"key", "ready"}, {"path", "/report.jpg"}}})}
    }));

    ASSERT_EQ(status::ok, responseStatus(response));
    const auto body = nlohmann::json::parse(stringBody(response));
    ASSERT_EQ(1u, body.at("items").size());
    EXPECT_EQ(previewSize, body.at("size"));
    EXPECT_EQ(previewSize, body.at("items").at(0).at("size"));
    EXPECT_EQ("queued", body.at("items").at(0).at("status"));
}

TEST_F(HttpSharePreviewTest, SharePreviewBatchClampsLargeRequestedSizeToConfiguredCacheSize) {
    const auto& configuredSizes = vh::config::Registry::get().caching.thumbnails.sizes;
    if (configuredSizes.empty()) GTEST_SKIP() << "No configured thumbnail sizes";

    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);

    const auto expectedSize = *std::ranges::max_element(configuredSizes);

    auto response = Router::handlePreviewBatch(previewBatchRequest({
        {"size", expectedSize + 512},
        {"items", nlohmann::json::array({{{"key", "large"}, {"path", "/report.jpg"}}})}
    }));

    ASSERT_EQ(status::ok, responseStatus(response));
    const auto body = nlohmann::json::parse(stringBody(response));
    ASSERT_EQ(1u, body.at("items").size());
    EXPECT_EQ(expectedSize, body.at("size"));
    EXPECT_EQ(expectedSize, body.at("items").at(0).at("size"));
}

TEST_F(HttpSharePreviewTest, SharePreviewBatchReportsMalformedItemsWithoutFailingRoute) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);

    auto response = Router::handlePreviewBatch(previewBatchRequest({
        {"size", previewSize},
        {"items", nlohmann::json::array({
            {{"key", "bad"}},
            {{"key", "ready"}, {"path", "/report.jpg"}}
        })}
    }));

    ASSERT_EQ(status::ok, responseStatus(response));
    const auto body = nlohmann::json::parse(stringBody(response));
    ASSERT_EQ(2u, body.at("items").size());
    EXPECT_EQ("error", body.at("items").at(0).at("status"));
    EXPECT_TRUE(body.at("items").at(0).contains("error"));
    EXPECT_EQ("queued", body.at("items").at(1).at("status"));
}

TEST_F(HttpSharePreviewTest, SharePreviewBatchQueuesConfiguredCacheMisses) {
    if (vh::config::Registry::get().caching.thumbnails.sizes.empty())
        GTEST_SKIP() << "No configured thumbnail sizes";

    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);
    std::filesystem::remove_all(engine->paths->thumbnailRoot / file->base32_alias);

    auto response = Router::handlePreviewBatch(previewBatchRequest({
        {"size", previewSize},
        {"items", nlohmann::json::array({{{"key", "miss"}, {"path", "/report.jpg"}}})}
    }));

    ASSERT_EQ(status::ok, responseStatus(response));
    const auto body = nlohmann::json::parse(stringBody(response));
    ASSERT_EQ(1u, body.at("items").size());
    EXPECT_EQ("queued", body.at("items").at(0).at("status"));
    EXPECT_FALSE(body.at("items").at(0).contains("url"));
}

TEST_F(HttpSharePreviewTest, SharePreviewRendersFallbackWhenThumbnailCacheIsMissing) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);

    std::filesystem::remove_all(engine->paths->thumbnailRoot / file->base32_alias);
    file->mime_type = "image/png";
    file->backing_path = testRoot / "backing" / "uploaded-image";
    std::filesystem::create_directories(file->backing_path.parent_path());
    const auto bytes = tinyPng();
    std::ofstream(file->backing_path, std::ios::binary)
        .write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));

    auto response = Router::handlePreview(previewRequest(
        "/preview?share=1&path=%2Freport.jpg&size=" + std::to_string(previewSize)));

    EXPECT_EQ(status::ok, responseStatus(response));
    EXPECT_FALSE(vectorBody(response).empty());
    EXPECT_NE("cached-thumbnail", vectorBody(response));
}

TEST_F(HttpSharePreviewTest, DeniesReadyShareSessionWithoutPreviewGrant) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Metadata));
    installSharePreviewHooks(session);

    auto response = Router::handlePreview(previewRequest(
        "/preview?share=1&path=%2Freport.jpg&size=" + std::to_string(previewSize)));

    EXPECT_EQ(status::forbidden, responseStatus(response));
    EXPECT_FALSE(session->user);
    EXPECT_NE(std::string::npos, stringBody(response).find("denied"));
}

TEST_F(HttpSharePreviewTest, DeniesTraversalOutsideShareScope) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Preview));
    installSharePreviewHooks(session);

    auto response = Router::handlePreview(previewRequest(
        "/preview?share=1&path=%2F..%2Fsecret.jpg&size=" + std::to_string(previewSize)));

    EXPECT_EQ(status::forbidden, responseStatus(response));
    EXPECT_FALSE(session->user);
    EXPECT_NE(std::string::npos, stringBody(response).find("escapes share root"));
}

TEST_F(HttpSharePreviewTest, HumanDownloadRejectsMissingRefreshCookie) {
    auto response = Router::handleDownload(previewRequest("/download?vault_id=42&path=%2Fshared%2Freport.jpg"));

    EXPECT_EQ(status::unauthorized, responseStatus(response));
    EXPECT_NE(std::string::npos, stringBody(response).find("Refresh token not set"));
}

TEST_F(HttpSharePreviewTest, ShareDownloadRejectsMissingShareRefreshCookie) {
    auto response = Router::handleDownload(previewRequest("/download?share=1&path=%2Freport.jpg"));

    EXPECT_EQ(status::unauthorized, responseStatus(response));
    EXPECT_NE(std::string::npos, stringBody(response).find("Share refresh token not set"));
}

TEST_F(HttpSharePreviewTest, ShareFileDownloadReadsShareRefreshCookieAndIgnoresHumanRefreshCookie) {
    file->size_bytes = 0;
    auto session = readySession(vh::share::bit(vh::share::Operation::Download));
    std::string shareRefresh;
    try {
        shareRefresh = issueShareRefresh(session);
    } catch (const std::exception& ex) {
        GTEST_SKIP() << "JWT secret store unavailable: " << ex.what();
    }
    installSharePreviewDependencies();

    auto req = previewRequest("/download?share=1&path=%2Freport.jpg");
    req.set(field::cookie, "refresh=not-a-share-token; share_refresh=" + shareRefresh);

    auto response = Router::handleDownload(std::move(req));

    EXPECT_EQ(status::ok, responseStatus(response));
    EXPECT_EQ("", vectorBody(response));
    EXPECT_EQ("attachment; filename=\"report.jpg\"; filename*=UTF-8''report.jpg", responseHeader(response, field::content_disposition));
    EXPECT_FALSE(session->user);
    ASSERT_FALSE(store->audits.empty());
    EXPECT_TRUE(std::ranges::any_of(store->audits, [](const auto& audit) {
        return audit && audit->event_type == "share.download.http";
    }));
}

TEST_F(HttpSharePreviewTest, MaxDownloadsCountsLogicalDownloadsNotRangeRequests) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Download));
    store->links.at("share-1")->max_downloads = 1;
    installSharePreviewHooks(session);

    // One logical download, however many range requests a player issues for it.
    for (int i = 0; i < 3; ++i) {
        auto req = previewRequest("/download/content?share=1&path=%2Freport.jpg");
        req.set(field::range, "bytes=" + std::to_string(i) + "-");
        EXPECT_EQ(status::partial_content, responseStatus(Router::handleDownload(std::move(req))));
    }
    EXPECT_EQ(1u, store->links.at("share-1")->download_count);
    EXPECT_EQ(1, std::ranges::count_if(store->audits, [](const auto& audit) {
        return audit && audit->event_type == "share.content.http";
    }));

    // HEAD never counts.
    EXPECT_EQ(status::ok, responseStatus(Router::handleDownload(
        request{verb::head, "/download/content?share=1&path=%2Freport.jpg", 11})));
    EXPECT_EQ(1u, store->links.at("share-1")->download_count);

    // A new logical download past the limit is refused.
    vh::protocols::http::access::clearCachesForTesting();
    auto refused = Router::handleDownload(previewRequest("/download?share=1&path=%2Freport.jpg"));
    EXPECT_EQ(status::forbidden, responseStatus(refused));
    EXPECT_NE(std::string::npos, stringBody(refused).find("max_downloads_reached"));
    EXPECT_EQ(1u, store->links.at("share-1")->download_count);
}

// GET /download/link?t=<token>: no cookie, no session, no page.
class HttpDirectLinkTest : public HttpSharePreviewTest {
protected:
    std::string makeLink(const uint32_t ops, const bool directory = false) {
        const auto token = vh::share::Token::generate(vh::share::TokenKind::PublicShare);
        auto link = std::make_shared<vh::share::Link>();
        link->id = "direct-1";
        link->vault_id = kVaultId;
        link->root_entry_id = directory ? kRootEntryId : file->id;
        link->root_path = directory ? "/shared" : "/shared/report.jpg";
        link->target_type = directory ? vh::share::TargetType::Directory : vh::share::TargetType::File;
        link->link_type = vh::share::LinkType::Download;
        link->access_mode = vh::share::AccessMode::Public;
        link->allowed_ops = ops;
        link->token_lookup_id = token.lookup_id;
        link->token_hash = token.hash;
        store->createLink(link);
        auto role = std::make_shared<vh::rbac::role::Vault>(vh::rbac::role::Vault::Reader());
        role->id = 2;
        role->assign(2, "public", link->vault_id);
        store->upsertVaultRoleForShare(link->id, link->vault_id, role);
        installSharePreviewDependencies();
        return token.raw;
    }

    static constexpr uint32_t kFileOps = static_cast<uint32_t>(vh::share::Operation::Metadata) |
                                         static_cast<uint32_t>(vh::share::Operation::Download);

    static vh::protocols::http::model::preview::Response get(const std::string& token, const std::string& agent = "a",
                                                             const std::string& range = {}) {
        auto req = previewRequestFor(token);
        req.set(field::user_agent, agent);
        if (!range.empty()) req.set(field::range, range);
        return Router::route(std::move(req));
    }

    static request previewRequestFor(const std::string& token) {
        return request{verb::get, "/download/link?t=" + token, 11};
    }
};

TEST_F(HttpDirectLinkTest, ServesTheFileAsAnAttachmentWithNoCookie) {
    const auto token = makeLink(kFileOps);
    const auto response = get(token);
    EXPECT_EQ(status::ok, responseStatus(response));
    EXPECT_EQ(tinyPng(), vectorBodyBytes(response));
    EXPECT_EQ("attachment; filename=\"report.jpg\"; filename*=UTF-8''report.jpg",
              responseHeader(response, field::content_disposition));
    EXPECT_EQ("no-store", responseHeader(response, field::cache_control));
    EXPECT_EQ("noindex, nofollow", responseHeader(response, std::string("X-Robots-Tag")));
}

TEST_F(HttpDirectLinkTest, ServesAFolderAsAZip) {
    using enum vh::share::Operation;
    const auto token = makeLink(vh::share::bit(Metadata) | vh::share::bit(List) | vh::share::bit(Download), true);
    const auto response = get(token);
    EXPECT_EQ(status::ok, responseStatus(response));
    EXPECT_EQ("application/zip", responseHeader(response, field::content_type));
    EXPECT_NE(std::string::npos, responseHeader(response, field::content_disposition).find("shared.zip"));
}

TEST_F(HttpDirectLinkTest, ResumingIsOneDownloadAndEveryClientCounts) {
    const auto token = makeLink(kFileOps);
    store->links.at("direct-1")->max_downloads = 2;
    EXPECT_EQ(status::ok, responseStatus(get(token)));
    EXPECT_EQ(status::partial_content, responseStatus(get(token, "a", "bytes=4-")));
    EXPECT_EQ(1u, store->links.at("direct-1")->download_count);
    EXPECT_EQ(status::ok, responseStatus(get(token, "b")));
    EXPECT_EQ(2u, store->links.at("direct-1")->download_count);
    EXPECT_EQ(status::forbidden, responseStatus(get(token, "c")));
}

TEST_F(HttpDirectLinkTest, RevokedExpiredAndUnknownLinksAnswerAlikeAndAWrongTokenWritesNothing) {
    const auto token = makeLink(kFileOps);
    ASSERT_EQ(status::ok, responseStatus(get(token)));

    // Revoking stops the very next request, the cached session included.
    store->links.at("direct-1")->revoked_at = kNow;
    const auto revoked = get(token);
    EXPECT_EQ(status::not_found, responseStatus(revoked));
    store->links.at("direct-1")->revoked_at.reset();
    store->links.at("direct-1")->expires_at = kNow - 1;
    EXPECT_EQ(stringBody(revoked), stringBody(get(token)));

    const auto sessions = store->sessions.size();
    const auto audits = store->audits.size();
    const auto other = vh::share::Token::generate(vh::share::TokenKind::PublicShare).raw;
    for (const auto& bad : {other, std::string("nonsense"), std::string{}}) {
        const auto response = get(bad);
        EXPECT_EQ(status::not_found, responseStatus(response));
        EXPECT_EQ(stringBody(revoked), stringBody(response));
    }
    EXPECT_EQ(sessions, store->sessions.size());
    EXPECT_EQ(audits, store->audits.size());
}

TEST_F(HttpDirectLinkTest, LinksThatAreNotDirectDownloadsOpenOnTheirPage) {
    const auto token = makeLink(kFileOps);
    auto& link = *store->links.at("direct-1");
    const auto isSentToItsPage = [&] {
        const auto response = get(token);
        const auto& page = std::get<string_response>(response);
        return page.result() == status::see_other && page[field::location] == "/share#" + token;
    };
    link.access_mode = vh::share::AccessMode::EmailValidated;
    EXPECT_TRUE(isSentToItsPage());
    link.access_mode = vh::share::AccessMode::Public;
    link.allowed_ops = vh::share::bit(vh::share::Operation::Preview);
    EXPECT_TRUE(isSentToItsPage());
    EXPECT_TRUE(store->sessions.empty());
    link.revoked_at = std::time(nullptr);
    EXPECT_EQ(status::not_found, responseStatus(get(token)));
}

// A download-only link for named people: their session, once they confirmed their address, is the download's key. It needs
// no cookie and no open page, so a browser's Resume goes on with it.
TEST_F(HttpDirectLinkTest, AConfirmedVisitorDownloadsWithTheirSession) {
    const auto token = makeLink(kFileOps);
    auto& link = *store->links.at("direct-1");
    link.access_mode = vh::share::AccessMode::EmailValidated;
    const auto hash = vh::share::EmailChallenge::hashEmail("alex@example.com");
    const auto recipient = store->upsertValidatedRecipient(link.id, "alex@example.com", hash);
    store->upsertRecipientVaultRoleAssignment(link.id, link.vault_id, recipient, store->vault_roles.at(link.id)->id, {});
    const auto opened = vh::protocols::http::access::hooks::shareManager()()->openPublicSession(token);
    ASSERT_FALSE(opened.ready());
    EXPECT_EQ(status::not_found, responseStatus(get(opened.session_token)));  // not confirmed yet
    store->verifySession(opened.session->id, hash);
    EXPECT_EQ(status::ok, responseStatus(get(opened.session_token)));
    EXPECT_EQ(1u, store->links.at("direct-1")->download_count);
    EXPECT_EQ(status::partial_content, responseStatus(get(opened.session_token, "a", "bytes=2-")));
    EXPECT_EQ(1u, store->links.at("direct-1")->download_count);
    link.revoked_at = std::time(nullptr);
    vh::rbac::bumpPolicyEpoch();
    EXPECT_EQ(status::not_found, responseStatus(get(opened.session_token)));
}

TEST_F(HttpDirectLinkTest, AConfirmedVisitorGetsAFolderAsAZip) {
    using enum vh::share::Operation;
    const auto token = makeLink(vh::share::bit(Metadata) | vh::share::bit(List) | vh::share::bit(Download), true);
    auto& link = *store->links.at("direct-1");
    link.access_mode = vh::share::AccessMode::EmailValidated;
    const auto hash = vh::share::EmailChallenge::hashEmail("alex@example.com");
    const auto recipient = store->upsertValidatedRecipient(link.id, "alex@example.com", hash);
    store->upsertRecipientVaultRoleAssignment(link.id, link.vault_id, recipient, store->vault_roles.at(link.id)->id, {});
    const auto opened = vh::protocols::http::access::hooks::shareManager()()->openPublicSession(token);
    store->verifySession(opened.session->id, hash);
    const auto response = get(opened.session_token);
    EXPECT_EQ(status::ok, responseStatus(response));
    EXPECT_NE(std::string::npos, responseHeader(response, field::content_disposition).find("shared.zip"));
}

TEST_F(HttpDirectLinkTest, LimitsNewSessionsPerLink) {
    const auto token = makeLink(kFileOps);
    for (int i = 0; i < 120; ++i) ASSERT_EQ(status::ok, responseStatus(get(token, "agent-" + std::to_string(i))));
    EXPECT_EQ(status::too_many_requests, responseStatus(get(token, "one-more")));
    EXPECT_EQ(status::ok, responseStatus(get(token, "agent-0")));  // a client already downloading isn't cut off
}

TEST_F(HttpSharePreviewTest, ShareFileDownloadDeniesMissingGrant) {
    file->size_bytes = 0;
    auto session = readySession(vh::share::bit(vh::share::Operation::Metadata));
    installSharePreviewHooks(session);

    auto response = Router::handleDownload(previewRequest("/download?share=1&path=%2Freport.jpg"));

    EXPECT_EQ(status::forbidden, responseStatus(response));
    EXPECT_FALSE(session->user);
}

TEST_F(HttpSharePreviewTest, ShareDownloadDeniesTraversalOutsideScope) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Download));
    installSharePreviewHooks(session);

    auto response = Router::handleDownload(previewRequest("/download?share=1&path=%2F..%2Fsecret.txt"));

    EXPECT_EQ(status::forbidden, responseStatus(response));
    EXPECT_FALSE(session->user);
    EXPECT_NE(std::string::npos, stringBody(response).find("escapes share root"));
}

TEST_F(HttpSharePreviewTest, ShareDirectoryArchiveRequiresListGrant) {
    auto session = readySession(vh::share::bit(vh::share::Operation::Download));
    installSharePreviewHooks(session);

    auto response = Router::handleDownload(previewRequest("/download?share=1&path=%2F"));

    EXPECT_EQ(status::forbidden, responseStatus(response));
    EXPECT_FALSE(session->user);
}

TEST_F(HttpSharePreviewTest, ShareDirectoryArchiveContainsScopedRelativeEntries) {
    file->size_bytes = 0;

    auto nested = std::make_shared<vh::fs::model::Directory>();
    nested->id = 12;
    nested->parent_id = static_cast<int32_t>(kRootEntryId);
    nested->name = "nested";
    nested->vault_id = static_cast<int32_t>(kVaultId);
    nested->path = "/shared/nested";

    auto nestedFile = std::make_shared<vh::fs::model::File>();
    nestedFile->id = 13;
    nestedFile->parent_id = static_cast<int32_t>(nested->id);
    nestedFile->name = "empty.txt";
    nestedFile->vault_id = static_cast<int32_t>(kVaultId);
    nestedFile->path = "/shared/nested/empty.txt";
    nestedFile->mime_type = "text/plain";
    nestedFile->size_bytes = 0;

    provider->add(nested);
    provider->add(nestedFile);

    auto outside = std::make_shared<vh::fs::model::File>();
    outside->id = 14;
    outside->name = "secret.txt";
    outside->vault_id = static_cast<int32_t>(kVaultId);
    outside->path = "/secret.txt";
    outside->size_bytes = 0;
    provider->add(outside);

    auto session = readySession(vh::share::bit(vh::share::Operation::Download) | vh::share::bit(vh::share::Operation::List));
    installSharePreviewHooks(session);

    auto response = Router::handleDownload(previewRequest("/download?share=1&path=%2F"));
    const auto* stream = std::get_if<vh::protocols::http::model::preview::StreamResponse>(&response);
    ASSERT_NE(stream, nullptr);  // streamed, never buffered
    const auto archive = vectorBody(response);

    EXPECT_EQ(status::ok, responseStatus(response));
    EXPECT_EQ(stream->length, archive.size());  // exact Content-Length up front
    EXPECT_EQ("application/zip", responseHeader(response, field::content_type));
    EXPECT_NE(std::string::npos, archive.find("report.jpg"));
    EXPECT_NE(std::string::npos, archive.find("nested/"));
    EXPECT_NE(std::string::npos, archive.find("nested/empty.txt"));
    EXPECT_EQ(std::string::npos, archive.find("/secret.txt"));
    EXPECT_EQ(std::string::npos, archive.find(".."));
    EXPECT_EQ("attachment; filename=\"shared.zip\"; filename*=UTF-8''shared.zip", responseHeader(response, field::content_disposition));

    const auto path = testRoot / "shared.zip";
    std::ofstream(path, std::ios::binary).write(archive.data(), static_cast<std::streamsize>(archive.size()));
    const auto listing = vh::test::zip::pythonCheck(path);
    if (!listing) GTEST_SKIP() << "python3 unavailable";
    EXPECT_EQ("", listing->badMember);
    std::vector<std::string> names;
    for (const auto& item : listing->items) names.push_back(item.name);
    EXPECT_EQ((std::vector<std::string>{"nested/", "nested/empty.txt", "report.jpg"}), names);
}

TEST_F(HttpSharePreviewTest, ShareDirectoryArchiveHeadIsCheapAndOneGetIsOneDownload) {
    const auto png = tinyPng();
    auto session = readySession(vh::share::bit(vh::share::Operation::Download) | vh::share::bit(vh::share::Operation::List));
    store->links.at("share-1")->max_downloads = 1;
    installSharePreviewHooks(session);

    // HEAD: the exact length, no reader, no download counted.
    auto head = Router::handleDownload(request{verb::head, "/download?share=1&path=%2F", 11});
    ASSERT_EQ(status::ok, responseStatus(head));
    const auto* headStream = std::get_if<vh::protocols::http::model::preview::StreamResponse>(&head);
    ASSERT_NE(headStream, nullptr);
    EXPECT_TRUE(headStream->headOnly);
    EXPECT_FALSE(headStream->reader);
    EXPECT_EQ(0u, store->links.at("share-1")->download_count);

    auto get = Router::handleDownload(previewRequest("/download?share=1&path=%2F"));
    ASSERT_EQ(status::ok, responseStatus(get));
    const auto body = vectorBody(get);
    EXPECT_EQ(headStream->length, body.size());
    EXPECT_NE(std::string::npos, body.find(std::string(png.begin(), png.end())));  // stored, not compressed
    EXPECT_EQ(1u, store->links.at("share-1")->download_count);

    // The next logical download is over the limit.
    vh::protocols::http::access::clearCachesForTesting();
    auto refused = Router::handleDownload(previewRequest("/download?share=1&path=%2F"));
    EXPECT_EQ(status::forbidden, responseStatus(refused));
    EXPECT_NE(std::string::npos, stringBody(refused).find("max_downloads_reached"));
    EXPECT_EQ(1u, store->links.at("share-1")->download_count);
}

TEST_F(HttpSharePreviewTest, ShareDirectoryArchiveOverTheEntryLimitIsRefusedBeforeAnyByte) {
    for (uint32_t i = 0; i < vh::protocols::http::handler::archive::kMaxEntries; ++i) {
        auto extra = std::make_shared<vh::fs::model::File>(*file);
        extra->id = 1000 + i;
        extra->name = "f" + std::to_string(i);
        extra->path = "/shared/" + extra->name;
        provider->add(extra);
    }
    auto session = readySession(vh::share::bit(vh::share::Operation::Download) | vh::share::bit(vh::share::Operation::List));
    installSharePreviewHooks(session);

    for (const auto method : {verb::head, verb::get}) {
        auto response = Router::handleDownload(request{method, "/download?share=1&path=%2F", 11});
        EXPECT_EQ(status::payload_too_large, responseStatus(response));
    }
    EXPECT_EQ(0u, store->links.at("share-1")->download_count);  // refused before counting
}

TEST_F(HttpSharePreviewTest, ShareDownloadSanitizesContentDispositionFilename) {
    file->size_bytes = 0;
    file->name = "bad\";name.txt";
    auto session = readySession(vh::share::bit(vh::share::Operation::Download));
    installSharePreviewHooks(session);

    auto response = Router::handleDownload(previewRequest("/download?share=1&path=%2Freport.jpg"));

    EXPECT_EQ(status::ok, responseStatus(response));
    EXPECT_EQ("attachment; filename=\"bad__name.txt\"; filename*=UTF-8''bad%22%3Bname.txt", responseHeader(response, field::content_disposition));
}

// #143: non-ASCII names went raw into filename="" and leading dots were stripped (".env" downloaded as "env").
TEST(HttpContentDisposition, CarriesUtf8FilenameStarAndAsciiFallbackAndKeepsLeadingDots) {
    EXPECT_EQ("attachment; filename=\"na_ve __.pdf\"; filename*=UTF-8''na%C3%AFve%20%E6%97%A5%E6%9C%AC.pdf",
              Router::attachmentContentDisposition("na\xC3\xAFve \xE6\x97\xA5\xE6\x9C\xAC.pdf"));
    EXPECT_EQ("attachment; filename=\".env\"; filename*=UTF-8''.env", Router::attachmentContentDisposition(".env"));
    EXPECT_EQ("attachment; filename=\"..hidden\"; filename*=UTF-8''..hidden",
              Router::attachmentContentDisposition("dir/..hidden"));
    EXPECT_EQ("attachment; filename=\"download\"; filename*=UTF-8''download", Router::attachmentContentDisposition(".."));
    EXPECT_EQ("attachment; filename=\"download\"; filename*=UTF-8''download", Router::attachmentContentDisposition("  "));
    EXPECT_EQ("attachment; filename=\"a__b.txt\"; filename*=UTF-8''a__b.txt",
              Router::attachmentContentDisposition("a\r\nb.txt"));
}

}
