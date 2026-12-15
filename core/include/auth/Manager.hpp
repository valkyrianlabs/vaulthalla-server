#pragma once

#include "session/Manager.hpp"
#include "auth/Fwd.hpp"
#include "rbac/identities/Fwd.hpp"
#include "protocols/ws/Fwd.hpp"
#include "storage/Fwd.hpp"

#include <memory>
#include <string>
#include <string_view>

namespace vh::auth {

class Manager {
public:
    // Creates the account (through identities::Manager) and its storage; returns the canonical user.
    std::shared_ptr<rbac::identities::User> registerUser(const rbac::identities::UserState& draft,
                                                         const std::string& password);

    // Checks a password sign-in. True when it signed the socket in (aal 1, amr {pwd}); false when the password was
    // right but a second factor is due (#357): the socket is then pending-MFA (auth/mfa/Pending.hpp), still without a
    // user, an access token or a refresh row. Refused with ops::Refused(kAlreadySignedIn) when the socket already has
    // a user. Throws std::runtime_error(kLoginFailed) for every other refusal: unknown name, wrong password,
    // deactivated or system-only account (#321). The specific reason is logged, never returned.
    bool loginUser(const std::string& name, const std::string& password,
                                      const std::shared_ptr<protocols::ws::Session>& session);
    static const char* const kLoginFailed;
    // ops::Refused code for a sign-in on a connection that already has a user (#354).
    static const std::string_view kAlreadySignedIn;

    std::shared_ptr<rbac::identities::User> changePassword(uint32_t userId, const std::string& oldPassword,
                                                           const std::string& newPassword);
    std::shared_ptr<rbac::identities::User> resetPassword(uint32_t userId, const std::string& newPassword);

    std::shared_ptr<rbac::identities::User> getUser(const std::string& name);
    std::shared_ptr<rbac::identities::User> getUser(uint32_t id);

    // Ends every session the user has: revokes their refresh tokens and drops their live sessions, so the next
    // request on an open socket is refused. Used when an account is deleted, deactivated, re-roled or reset.
    void revokeSessions(uint32_t userId);
};

}
