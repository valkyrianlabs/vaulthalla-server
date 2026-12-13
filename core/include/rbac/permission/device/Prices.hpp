#pragma once

#include "rbac/permission/template/ModuleSet.hpp"
#include "rbac/permission/template/Traits.hpp"

namespace vh::rbac::permission {
namespace device {
// Stable bit positions on the introducing peer, separate from every user, group and vault grant.
enum class PricePermissions : uint8_t { Request = 1, Accept = 2, Relay = 4 };
}

template<> struct PermissionTraits<device::PricePermissions> {
    using Entry = PermissionEntry<device::PricePermissions>;
    static constexpr std::array entries{
        Entry{device::PricePermissions::Request, "request", "Request API links to publishers introduced by this device."},
        Entry{device::PricePermissions::Accept, "accept", "Accept automatic price links introduced by this device."},
        Entry{device::PricePermissions::Relay, "relay", "Pass price introductions between participating devices."},
    };
};

namespace device {
struct Prices final : ModuleSet<uint8_t, PricePermissions, uint8_t> {
    using ModuleSet::ModuleSet;
    [[nodiscard]] const char* name() const override { return "prices"; }
    [[nodiscard]] const char* flagPrefix() const override { return "prices"; }
    [[nodiscard]] std::vector<std::string> getFlags() const override { return getFlagsWithOwn(); }
    [[nodiscard]] std::string toFlagsString() const override { return joinFlagsWithOwn(); }
    [[nodiscard]] std::string toString(uint8_t indent) const override {
        return std::string(indent, ' ') + "Prices " + toFlagsString();
    }
    [[nodiscard]] PackedPermissionExportT<Mask> exportPermissions() const {
        return packAndExportWithOwn("device.prices");
    }
};
}
} // namespace vh::rbac::permission
