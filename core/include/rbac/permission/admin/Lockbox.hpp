#pragma once

#include "rbac/permission/template/ModuleSet.hpp"
#include "rbac/permission/template/Traits.hpp"

#include <cstdint>
#include <nlohmann/json_fwd.hpp>

namespace vh::rbac::permission {
    namespace admin {
        // Lockbox (design/core/lockbox.md "Permissions and settings"): one-time sealed credential requests. Use creates
        // lockboxes and manages your own (list, get, collect, purge, revoke, delete); ManageAll lists, revokes and
        // deletes anyone's, and never collects (the node holds nothing it could open, and only the opener can).
        // Super admins hold every bit; no other built-in role holds any. Bit positions are persisted in
        // admin_role.lockbox_permissions (migration 175): append new bits, never renumber.
        enum class LockboxPermissions : uint8_t {
            None = 0,
            Use = 1 << 0,
            ManageAll = 1 << 1,
            All = Use | ManageAll
        };
    }

    template<>
    struct PermissionTraits<admin::LockboxPermissions> {
        using Entry = PermissionEntry<admin::LockboxPermissions>;

        static constexpr std::array entries{
            Entry{admin::LockboxPermissions::Use, "use",
                  "Allows using Lockbox: sending one-time sealed credential requests and managing your own."},
            Entry{admin::LockboxPermissions::ManageAll, "manage_all",
                  "Allows listing, revoking and deleting anyone's lockboxes (never collecting them)."},
        };
    };

    namespace admin {
        struct Lockbox final : ModuleSet<uint8_t, LockboxPermissions, uint8_t> {
            static constexpr const auto *FLAG_CONTEXT = "lockbox";

            Lockbox() = default;

            explicit Lockbox(const Mask &mask) : ModuleSet(mask) {}

            [[nodiscard]] const char *name() const override { return FLAG_CONTEXT; }
            [[nodiscard]] const char *flagPrefix() const override { return FLAG_CONTEXT; }
            [[nodiscard]] Mask toMask() const override;
            void fromMask(Mask mask) override;
            [[nodiscard]] std::string toFlagsString() const override;

            [[nodiscard]] std::vector<std::string> getFlags() const override {
                return getFlagsWithOwn();
            }

            [[nodiscard]] PackedPermissionExportT<Mask> exportPermissions() const {
                return packAndExportWithOwn("admin.lockbox");
            }

            [[nodiscard]] std::string toString(uint8_t indent) const override;

            [[nodiscard]] bool canUse() const noexcept { return has(LockboxPermissions::Use); }
            [[nodiscard]] bool canManageAll() const noexcept { return has(LockboxPermissions::ManageAll); }

            static Lockbox None() {
                Lockbox s;
                s.clear();
                return s;
            }

            static Lockbox Full() {
                Lockbox s;
                s.clear();
                s.grant(LockboxPermissions::All);
                return s;
            }
        };

        void to_json(nlohmann::json &j, const Lockbox &s);

        void from_json(const nlohmann::json &j, Lockbox &s);
    }
}
