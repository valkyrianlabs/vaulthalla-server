#pragma once

#include "rbac/identities/User.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <vector>

// The host's filesystem entry, which a caller may name instead of a vault id or path. The resolver cores never read
// it: they hand the context to the host's ContextPolicy, and the daemon resolves the entry's vault (resolver::Vault,
// rbac/fs/Decide.hpp). Declared here only so the context can carry it; a host without one leaves it null.
namespace vh::fs::model {
    struct Entry;
}

namespace vh::rbac::resolver::vault {
    template<typename EnumT>
    struct Context {
        static_assert(std::is_enum_v<EnumT>, "vh::rbac::vault::Context<EnumT>: EnumT must be an enum type");

        std::shared_ptr<rbac::identities::User> user;
        std::optional<EnumT> permission{std::nullopt};
        std::vector<EnumT> permissions{};
        std::optional<std::string> target_subject_type{std::nullopt};
        std::optional<uint32_t> target_subject_id{std::nullopt};
        std::optional<uint32_t> vault_id{std::nullopt};
        std::optional<std::filesystem::path> path{std::nullopt};
        std::shared_ptr<::vh::fs::model::Entry> entry{nullptr};

        [[nodiscard]] bool isValid() const {
            return !!user && (permission || !permissions.empty());
        }
    };
}
