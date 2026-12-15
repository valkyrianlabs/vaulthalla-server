#pragma once

#include <cstdint>

namespace vh::rbac {
    // What the RBAC resolvers read from a vault: its id and its owner's id. The daemon's vault model
    // (vault/model/Vault.hpp) derives from it; another host hands the resolvers its own.
    struct VaultRef { uint32_t id{}, owner_id{}; };
}
