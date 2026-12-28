#pragma once

#include "rbac/identities/Fwd.hpp"

#include <cstdint>
#include <optional>
#include <set>
#include <string>

namespace vh::db::query::identities {

// Row writes behind identities::Manager (the only caller: identity state changes go through the Manager so every
// canonical object is republished). Reads are identities::Manager / db::query::identities::Loader.
class User {
public:
    // Inserts the account with its admin role, global vault policy and direct vault roles. Returns the new id.
    static unsigned int createUser(const vh::rbac::identities::UserState& draft, const std::string& passwordHash);

    // Name, email, active flag, Linux uid, updated_by, admin role, global vault policy and direct vault roles. Never
    // the password hash.
    static void updateUser(unsigned int id, const vh::rbac::identities::UserState& next);

    static void updateUserPassword(unsigned int userId, const std::string& passwordHash);
    static void deleteUser(unsigned int userId);
    static void updateLastLoggedInUser(unsigned int userId);
    static void bootstrapSetAdminLinuxUID(unsigned int linuxUid, std::optional<unsigned int> updatedBy = std::nullopt);

    [[nodiscard]] static bool authenticateUser(const std::string& name, const std::string& password);
    [[nodiscard]] static bool userExists(const std::string& name);
    [[nodiscard]] static bool adminUserExists();

    // A choice of the person's own, no part of the identity: whether an upload that replaces a file asks first.
    [[nodiscard]] static bool asksBeforeReplace(unsigned int userId);
    // Asking again ends what the person said for single vaults, too.
    static void setAsksBeforeReplace(unsigned int userId, bool ask);
    // The same in one vault, where the trash can't keep what is replaced (replace_unasked). No such vault: nothing happens.
    [[nodiscard]] static bool asksBeforeLosing(unsigned int userId, unsigned int vaultId);
    static void setAsksBeforeLosing(unsigned int userId, unsigned int vaultId, bool ask);
    [[nodiscard]] static std::set<uint32_t> vaultsUnasked(unsigned int userId);
};

}
