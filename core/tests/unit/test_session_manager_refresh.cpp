#include "auth/session/Manager.hpp"
#include "auth/model/Token.hpp"
#include "auth/model/RefreshToken.hpp"
#include "auth/model/TokenPair.hpp"
#include "auth/session/Issuer.hpp"
#include "auth/session/Validator.hpp"
#include "rbac/identities/User.hpp"
#include "protocols/ws/Router.hpp"
#include "protocols/ws/Session.hpp"
#include "runtime/Deps.hpp"
#include "share/Principal.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

namespace vh::auth::session::test_refresh {

std::shared_ptr<protocols::ws::Session> baseSession() {
    auto session = std::make_shared<protocols::ws::Session>(std::make_shared<protocols::ws::Router>());
    session->ipAddress = "127.0.0.1";
    session->userAgent = "session-manager-refresh-test";
    return session;
}

std::shared_ptr<share::Principal> sharePrincipal() {
    auto principal = std::make_shared<share::Principal>();
    principal->share_id = "share-id";
    principal->share_session_id = "share-session-id";
    principal->vault_id = 42;
    principal->root_entry_id = 7;
    principal->root_path = "/share";
    return principal;
}

std::shared_ptr<protocols::ws::Session> readyShareSession() {
    auto session = baseSession();
    session->setSharePrincipal(sharePrincipal(), "vhss_ready");
    return session;
}

std::shared_ptr<protocols::ws::Session> pendingShareSession() {
    auto session = baseSession();
    session->setPendingShareSession("share-session-id", "vhss_pending");
    return session;
}

std::shared_ptr<rbac::identities::User> testUser(const uint32_t id = 17) {
    vh::rbac::identities::UserState userState;
    userState.name = "session-refresh-human";
    auto user = vh::rbac::identities::User::detached(id, std::move(userState));
    return user;
}

class SessionManagerRefreshTest : public ::testing::Test {
protected:
    void SetUp() override {
        Issuer::setJwtSecretForTesting("session-manager-refresh-test-secret");
    }

    void TearDown() override {
        Issuer::clearJwtSecretForTesting();
    }
};

TEST_F(SessionManagerRefreshTest, ShareRegistrationIndexesCurrentRefreshJtiAndValidatesRawToken) {
    Manager manager;
    auto session = readyShareSession();

    manager.rotateShareRefreshToken(session);

    const auto jti = session->tokens->shareRefreshToken->jti;
    const auto raw = session->tokens->shareRefreshToken->rawToken;

    EXPECT_EQ(nullptr, manager.get(jti));
    EXPECT_EQ(session, manager.getShareByRefreshJti(jti));
    EXPECT_EQ(session, manager.validateRawShareRefreshToken(raw));
    EXPECT_THROW((void)manager.validateRawRefreshToken(raw), std::invalid_argument);
}

TEST_F(SessionManagerRefreshTest, ShareRefreshCookieBootstrapIndexesPendingCredential) {
    Manager manager;
    auto session = baseSession();

    manager.rotateShareRefreshToken(session);

    const auto jti = session->tokens->shareRefreshToken->jti;
    const auto raw = session->tokens->shareRefreshToken->rawToken;

    EXPECT_EQ(session, manager.getShareByRefreshJti(jti));
    EXPECT_THROW((void)manager.validateRawShareRefreshToken(raw), std::invalid_argument);
    EXPECT_THROW((void)manager.validateRawRefreshToken(raw), std::invalid_argument);
}

TEST_F(SessionManagerRefreshTest, ShareRefreshRotationRemovesOldJtiAndIndexesNewJti) {
    Manager manager;
    auto session = readyShareSession();

    manager.rotateShareRefreshToken(session);
    const auto oldJti = session->tokens->shareRefreshToken->jti;
    const auto oldRaw = session->tokens->shareRefreshToken->rawToken;

    manager.rotateShareRefreshToken(session);
    const auto newJti = session->tokens->shareRefreshToken->jti;
    const auto newRaw = session->tokens->shareRefreshToken->rawToken;

    EXPECT_NE(oldJti, newJti);
    EXPECT_EQ(nullptr, manager.getShareByRefreshJti(oldJti));
    EXPECT_EQ(session, manager.getShareByRefreshJti(newJti));
    EXPECT_THROW((void)manager.validateRawShareRefreshToken(oldRaw), std::invalid_argument);
    EXPECT_EQ(session, manager.validateRawShareRefreshToken(newRaw));
}

TEST_F(SessionManagerRefreshTest, PendingShareDoesNotValidateUntilPromotionPreservesCurrentJti) {
    Manager manager;
    auto session = pendingShareSession();

    manager.rotateShareRefreshToken(session);
    const auto jti = session->tokens->shareRefreshToken->jti;
    const auto raw = session->tokens->shareRefreshToken->rawToken;

    EXPECT_EQ(session, manager.getShareByRefreshJti(jti));
    EXPECT_THROW((void)manager.validateRawShareRefreshToken(raw), std::invalid_argument);

    session->setSharePrincipal(sharePrincipal(), session->shareSessionToken());
    manager.cache(session);

    EXPECT_EQ(session, manager.getShareByRefreshJti(jti));
    EXPECT_EQ(session, manager.validateRawShareRefreshToken(raw));
}

TEST_F(SessionManagerRefreshTest, HumanAndShareRefreshIndexesStaySeparate) {
    Manager manager;

    auto shareSession = readyShareSession();
    manager.rotateShareRefreshToken(shareSession);
    const auto shareRaw = shareSession->tokens->shareRefreshToken->rawToken;

    auto humanSession = baseSession();
    manager.rotateRefreshToken(humanSession);
    humanSession->setAuthenticatedUser(testUser());
    manager.cache(humanSession);
    const auto oldHumanJti = humanSession->tokens->refreshToken->jti;

    manager.rotateRefreshToken(humanSession);
    const auto newHumanJti = humanSession->tokens->refreshToken->jti;
    const auto humanRaw = humanSession->tokens->refreshToken->rawToken;

    EXPECT_EQ(nullptr, manager.get(oldHumanJti));
    EXPECT_EQ(humanSession, manager.get(newHumanJti));
    EXPECT_EQ(nullptr, manager.getShareByRefreshJti(newHumanJti));

    EXPECT_THROW((void)manager.validateRawRefreshToken(shareRaw), std::invalid_argument);
    EXPECT_THROW((void)manager.validateRawShareRefreshToken(humanRaw), std::invalid_argument);
}

TEST_F(SessionManagerRefreshTest, RemoveEvictsUnauthenticatedSessionFromRuntimeCache) {
    Manager manager;
    auto session = baseSession();

    manager.cache(session);

    EXPECT_EQ(session, manager.get(session->uuid));
    EXPECT_EQ(1u, manager.getActive().size());

    manager.remove(session);

    EXPECT_EQ(nullptr, manager.get(session->uuid));
    EXPECT_TRUE(manager.getActive().empty());
}

TEST_F(SessionManagerRefreshTest, RemoveEvictsHumanIndexesWithoutRevokingRefreshToken) {
    Manager manager;
    auto session = baseSession();

    manager.rotateRefreshToken(session);
    session->setAuthenticatedUser(testUser());
    manager.cache(session);

    const auto jti = session->tokens->refreshToken->jti;
    const auto raw = session->tokens->refreshToken->rawToken;
    const auto hash = session->tokens->refreshToken->hashedToken;

    EXPECT_EQ(session, manager.get(session->uuid));
    EXPECT_EQ(session, manager.get(jti));
    EXPECT_EQ(1u, manager.getSessionsByUserId(session->user->id).size());

    manager.remove(session);

    EXPECT_EQ(nullptr, manager.get(session->uuid));
    EXPECT_EQ(nullptr, manager.get(jti));
    EXPECT_TRUE(manager.getSessionsByUserId(session->user->id).empty());
    ASSERT_TRUE(session->tokens->refreshToken);
    EXPECT_FALSE(session->tokens->refreshToken->revoked);
    EXPECT_EQ(raw, session->tokens->refreshToken->rawToken);
    EXPECT_EQ(hash, session->tokens->refreshToken->hashedToken);
}

// Every command of a signed-in connection caches its session again: the account's list still holds it once.
TEST_F(SessionManagerRefreshTest, AConnectionIsListedOnceForItsUserHoweverManyCommandsItSends) {
    Manager manager;
    const auto signedIn = [&] {
        auto session = baseSession();
        manager.rotateRefreshToken(session);
        session->setAuthenticatedUser(testUser());
        Issuer::accessToken(session);
        manager.cache(session);
        return session;
    };
    const auto session = signedIn();
    const auto otherTab = signedIn();

    for (int i = 0; i < 50; ++i)
        for (const auto& s : {session, otherTab})
            ASSERT_TRUE(manager.validate(s, s->tokens->accessToken->rawToken));

    const auto listed = manager.getSessionsByUserId(17);
    EXPECT_EQ(2u, listed.size());
    EXPECT_EQ(1, std::ranges::count(listed, session));
    EXPECT_EQ(1, std::ranges::count(listed, otherTab));

    manager.remove(session);
    EXPECT_EQ(std::vector{otherTab}, manager.getSessionsByUserId(17));
    manager.remove(otherTab);
    EXPECT_TRUE(manager.getSessionsByUserId(17).empty());
}

TEST_F(SessionManagerRefreshTest, AConnectionWhoseUserChangesIsListedForTheNewUserOnly) {
    Manager manager;
    const auto session = baseSession();
    manager.rotateRefreshToken(session);
    session->setAuthenticatedUser(testUser(17));
    manager.cache(session);

    session->setAuthenticatedUser(testUser(18));
    manager.cache(session);
    EXPECT_TRUE(manager.getSessionsByUserId(17).empty());
    EXPECT_EQ(std::vector{session}, manager.getSessionsByUserId(18));

    session->user = nullptr;
    manager.cache(session);
    EXPECT_TRUE(manager.getSessionsByUserId(18).empty());
    EXPECT_EQ(session, manager.get(session->uuid));
}

TEST_F(SessionManagerRefreshTest, RemoveEvictsShareIndexesWithoutRevokingRefreshToken) {
    Manager manager;
    auto session = readyShareSession();

    manager.rotateShareRefreshToken(session);

    const auto jti = session->tokens->shareRefreshToken->jti;
    const auto raw = session->tokens->shareRefreshToken->rawToken;
    const auto hash = session->tokens->shareRefreshToken->hashedToken;

    EXPECT_EQ(session, manager.get(session->uuid));
    EXPECT_EQ(session, manager.getShareByRefreshJti(jti));

    manager.remove(session);

    EXPECT_EQ(nullptr, manager.get(session->uuid));
    EXPECT_EQ(nullptr, manager.getShareByRefreshJti(jti));
    ASSERT_TRUE(session->tokens->shareRefreshToken);
    EXPECT_FALSE(session->tokens->shareRefreshToken->revoked);
    EXPECT_EQ(raw, session->tokens->shareRefreshToken->rawToken);
    EXPECT_EQ(hash, session->tokens->shareRefreshToken->hashedToken);
}

TEST_F(SessionManagerRefreshTest, InvalidateStillRevokesRuntimeOnlyAccessTokenAndRemovesIndexes) {
    Manager manager;
    auto session = baseSession();
    session->tokens->accessToken = std::make_shared<vh::auth::model::Token>();

    manager.cache(session);

    EXPECT_EQ(session, manager.get(session->uuid));

    manager.invalidate(session);

    EXPECT_EQ(nullptr, manager.get(session->uuid));
    EXPECT_TRUE(manager.getActive().empty());
    EXPECT_TRUE(session->tokens->accessToken->revoked);
}

}
