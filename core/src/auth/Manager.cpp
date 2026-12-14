#include "auth/Manager.hpp"
#include "connector/Grants.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "auth/session/Manager.hpp"
#include "auth/registration/Validator.hpp"
#include "crypto/util/hash.hpp"
#include "db/query/identities/Loader.hpp"
#include "db/query/auth/RefreshToken.hpp"
#include "storage/Manager.hpp"
#include "protocols/ws/Session.hpp"
#include "log/Registry.hpp"
#include "audit/Trail.hpp"
#include "crypto/secrets/Manager.hpp"
#include "runtime/Deps.hpp"
#include "auth/session/Issuer.hpp"
#include "auth/Bootstrap.hpp"
#include "auth/session/Assurance.hpp"
#include "auth/mfa/Pending.hpp"
#include "auth/mfa/SignIn.hpp"
#include "ops/Error.hpp"

#include <sodium.h>
#include <array>
#include <stdexcept>
#include <uuid/uuid.h>

using namespace vh::auth;
using namespace vh::auth::model;
using vh::rbac::identities::User;
using vh::rbac::identities::Group;
using namespace vh::crypto;
using namespace vh::storage;
using namespace vh::protocols::ws;

namespace vh::auth {
namespace {
void validateNewPassword(const std::string& newPassword) {
    if (const auto violation = registration::Validator::passwordPolicyViolation(newPassword))
        throw std::runtime_error("New password does not meet password policy: " + *violation);
}

std::string hashNewPassword(const std::string& newPassword) {
    validateNewPassword(newPassword);

    auto passwordHash = hash::password(newPassword);
    if (passwordHash.empty()) throw std::runtime_error("Failed to hash new password");
    return passwordHash;
}
}

std::shared_ptr<User> Manager::registerUser(const rbac::identities::UserState& draft, const std::string& password) {
    registration::Validator::validateRegistration(draft, password);

    auto& identities = vh::identities::manager();
    const auto user = identities.createUser(draft, hash::password(password));
    try {
        runtime::Deps::get().storageManager->initUserStorage(user);
    } catch (...) {
        // Don't leave a half-registered account behind an error response.
        identities.deleteUser(user->id);
        throw;
    }

    log::Registry::auth()->info("[AuthManager] User registered: {}", draft.name);
    return user;
}

// Credentials always come from the database (never from cached identity state): accounts change through the CLI and
// the web alike, and a login or a password check against a cached copy honoured renamed, deactivated, demoted and
// even deleted accounts.
// Every refused sign-in looks the same to the client (#321): the same message, and one Argon2id verify whether or not
// the account exists, so neither the reply nor its timing says which part was wrong. The reason goes to the server log.
const char* const Manager::kLoginFailed = "Invalid username or password";
const std::string_view Manager::kAlreadySignedIn = "already_signed_in";

namespace {
// A valid Argon2id hash of a random secret nobody knows, made once (the first unknown name also pays for hashing it):
// unknown names are verified against it so they cost what a real account costs.
const std::string& unknownUserHash() {
    static const std::string hash = [] {
        std::array<unsigned char, 32> secret{};
        randombytes_buf(secret.data(), secret.size());
        std::string material(reinterpret_cast<const char*>(secret.data()), secret.size());
        auto h = hash::password(material);
        sodium_memzero(material.data(), material.size());
        sodium_memzero(secret.data(), secret.size());
        return h;
    }();
    return hash;
}

// The account name as typed (it may name no account) and why, never the password.
[[noreturn]] void refuseLogin(const std::string& name, const char* reason, const std::shared_ptr<Session>& session,
                              const std::optional<uint32_t> userId = std::nullopt) {
    log::Registry::auth()->warn("[AuthManager] Sign-in refused for '{}': {}", name, reason);
    audit::record({.action = "auth.login.failure", .outcome = audit::Outcome::Failure, .actor_id = userId,
                   .actor = name, .details = {{"reason", reason}, {"ip", session ? session->ipAddress : ""}}},
                  "[auth] sign-in refused for '" + name + "': " + reason, spdlog::level::warn);
    throw std::runtime_error(Manager::kLoginFailed);
}
}

bool Manager::loginUser(const std::string& name, const std::string& password, const std::shared_ptr<Session>& session) {
    if (!session) throw std::invalid_argument("Sign-in needs a session");
    // #354: a socket signs in once. One that already has a user (signed in, or rehydrated from its cookie) is refused
    // before any password is checked, so a planted cookie's session can never be re-promoted as someone else's.
    if (session->user) throw ops::Refused(std::string(kAlreadySignedIn), "This connection is already signed in");
    // #357: a pending sign-in has had its password; it finishes with the factor or starts over on a new connection.
    if (session->mfa().pendingKind()) throw std::runtime_error("This connection is finishing a sign-in");
    const auto credentials = db::query::identities::Loader::credentialsByName(name);
    if (!credentials) {
        (void)hash::verifyPassword(password, unknownUserHash());
        refuseLogin(name, "no such account", session);
    }
    // Verify first, whatever the account state, so a deactivated or system-only account costs the same.
    const bool passwordOk = hash::verifyPassword(password, credentials->passwordHash);
    if (credentials->systemOnly) refuseLogin(name, "system-only account", session, credentials->id);
    if (!credentials->active) refuseLogin(name, "account deactivated", session, credentials->id);
    if (!passwordOk) refuseLogin(name, "wrong password", session, credentials->id);

    const auto user = vh::identities::manager().user(credentials->id);
    if (!user) refuseLogin(name, "account removed during sign-in", session, credentials->id);

    // #357: when a second factor is due (an enrolled factor, or the MFA policy), the socket is left pending: no user,
    // no access token, no refresh row. The factor's handler completes the sign-in.
    if (mfa::signin::beginIfDue(session, user)) {
        log::Registry::auth()->info("[AuthManager] Password accepted for {}; a second factor is due", name);
        return false;
    }

    mfa::signin::complete(session, user, auth::session::assurance::password(), "password");
    log::Registry::auth()->info("[AuthManager] User logged in: {}", name);
    return true;
}

std::shared_ptr<User> Manager::changePassword(const uint32_t userId, const std::string& oldPassword,
                                              const std::string& newPassword) {
    const auto user = getUser(userId);
    const auto credentials = db::query::identities::Loader::credentialsById(userId);
    if (!credentials) throw std::runtime_error("User not found: " + std::to_string(userId));
    if (credentials->systemOnly) throw std::runtime_error("System-only users cannot change passwords");
    if (credentials->remote) throw std::runtime_error("Remote accounts have no password on this server");

    const auto name = user->name();
    if (!hash::verifyPassword(oldPassword, credentials->passwordHash)) throw std::runtime_error(
        "Invalid old password for user: " + name);

    vh::identities::manager().setPasswordHash(userId, hashNewPassword(newPassword));

    audit::record({.action = "auth.password.change", .actor_id = userId, .actor = name},
                  "[auth] " + name + " changed their password");
    log::Registry::auth()->info("[AuthManager] Changing password for user: {}", name);
    if (name == bootstrap::kSuperAdminName) (void)bootstrap::onSuperAdminPasswordChanged();

    return user;
}

std::shared_ptr<User> Manager::resetPassword(const uint32_t userId, const std::string& newPassword) {
    const auto user = getUser(userId);
    if (user->systemOnly()) throw std::runtime_error("System-only users cannot receive normal user passwords");
    if (user->remote()) throw std::runtime_error("Remote accounts have no password on this server");

    vh::identities::manager().setPasswordHash(userId, hashNewPassword(newPassword));

    const auto name = user->name();
    audit::record({.action = "auth.password.reset", .vault_id = std::nullopt,
                   .details = {{"user_id", userId}, {"user", name}}},
                  "[auth] the password of " + name + " was reset");
    log::Registry::auth()->info("[AuthManager] Reset password for user: {}", name);
    if (name == bootstrap::kSuperAdminName) (void)bootstrap::onSuperAdminPasswordChanged();

    return user;
}

std::shared_ptr<User> Manager::getUser(const std::string& name) {
    if (const auto user = vh::identities::manager().userByName(name)) return user;
    throw std::runtime_error("User not found: " + name);
}

std::shared_ptr<rbac::identities::User> Manager::getUser(const uint32_t id) {
    if (const auto user = vh::identities::manager().user(id)) return user;
    throw std::runtime_error("User not found: " + std::to_string(id));
}

void Manager::revokeSessions(const uint32_t userId) {
    // Refresh tokens first, so no live session can rehydrate from one while the runtime sessions are dropped.
    db::query::auth::RefreshToken::revokeAll(userId);
    // Connected apps (remote connectors) end with the sessions: "sign out everywhere" means every token.
    try {
        (void)connector::revokeForUser(userId, connector::Revocation::SessionsRevoked);
    } catch (const std::exception& e) {
        log::Registry::auth()->error("[AuthManager] Failed to revoke the connector grants of user id {}: {}", userId, e.what());
    }
    if (const auto& sessions = runtime::Deps::get().sessionManager)
        for (const auto& session : sessions->getSessionsByUserId(userId)) {
            try {
                sessions->invalidate(session);
                // A paired device's session has no token to revoke: it ends now, and its next connection is
                // authorized afresh (or refused) at the TLS handshake.
                if (session->isDeviceSession()) session->close();
            } catch (const std::exception& e) {
                log::Registry::auth()->error("[AuthManager] Failed to invalidate a session of user id {}: {}", userId, e.what());
            }
        }
    log::Registry::auth()->info("[AuthManager] Revoked sessions for user id {}", userId);
}
}
