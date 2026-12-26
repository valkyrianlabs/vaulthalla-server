#pragma once

#include "rbac/permission/vault/Filesystem.hpp"
#include "rbac/s3/policy/Decision.hpp"
#include "rbac/s3/policy/Request.hpp"
#include "rbac/Fwd.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

namespace vh::rbac::s3::policy {

// What a gateway key adds to its principal's own rules on one vault. The principal's are always the ceiling.
struct KeyRules {
    std::optional<Decision::Reason> refused{};       // why the key reaches nothing there, whatever its principal may do
    std::shared_ptr<const role::Vault> role{};       // the key's role there, its overrides included; null: the key has
                                                     // no rules of its own (no key, or scope user_access)
};

struct Evaluator {
    [[nodiscard]] static Decision evaluate(const S3PolicyRequest& request);

    // The key's part of evaluate(), read once for a request that decides on many paths (a listing). `principal` is set.
    [[nodiscard]] static KeyRules keyRules(const std::shared_ptr<rbac::identities::User>& principal,
                                           uint32_t credentialId, const std::string& scopeMode, uint32_t vaultId);

    [[nodiscard]] static std::optional<permission::vault::FilesystemAction> filesystemActionFor(
        S3Action action,
        bool objectExists,
        bool isDirectoryMarker);
};

} // namespace vh::rbac::s3::policy
