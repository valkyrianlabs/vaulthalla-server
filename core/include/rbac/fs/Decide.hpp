#pragma once

#include "fs/Fwd.hpp"
#include "rbac/identities/Fwd.hpp"
#include "rbac/fs/policy/Decision.hpp"
#include "rbac/permission/vault/Filesystem.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>

// The daemon's filesystem decision for an account: it resolves the target (the vault's storage engine, the entry from
// the filesystem cache, FUSE and vault paths), applies a mirrored vault's grant (rbac/Mirrored.hpp), and picks the
// roles that apply (the account's own vault role, its groups', its global policy in the vault's scope) from the
// identities. The decision itself is the rules set's rbac::fs::policy::Evaluator.
namespace vh::rbac::fs {
    struct Request {
        std::shared_ptr<rbac::identities::User> user;
        permission::vault::FilesystemAction action{};
        std::optional<uint32_t> vaultId{};
        std::optional<std::filesystem::path> path{};
        std::shared_ptr<vh::fs::model::Entry> entry{};

        [[nodiscard]] bool hasEntry() const noexcept { return !!entry; }
        [[nodiscard]] bool hasPath() const noexcept { return path.has_value(); }
    };

    [[nodiscard]] policy::Decision decide(const Request &req);
}
