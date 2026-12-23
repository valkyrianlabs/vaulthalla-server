#pragma once

#include "storage/RemoteAccess.hpp"
#include "vault/model/RemoteRef.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// The catalog side of the remote access gate (storage/RemoteAccess.hpp): vault_remote_access, migration 140;
// one row per remote since migration 203.
namespace vh::db::query::vault {

class RemoteAccess {
public:
    using State = ::vh::storage::remote_access::State;
    using Mode = ::vh::storage::remote_access::Mode;

    // The remote's row; nullopt without one (full).
    [[nodiscard]] static std::optional<State> get(RemoteRef remote);
    // Writes the row (the vault must be a live S3 vault: false, nothing written, otherwise) and returns it as stored.
    [[nodiscard]] static std::optional<State> set(RemoteRef remote, Mode mode, const std::optional<std::string>& reason,
                                                  const std::string& setBy);
    // Rows whose access is not full, of live vaults, with the vault's name.
    struct Restricted {
        State state;
        std::string vault_name;
        std::string remote_name;
        bool several{};   // the vault has other remotes
        bool paused{};    // the remote's state, whatever the access; `state` has no reason or author then
    };
    [[nodiscard]] static std::vector<Restricted> restricted();
};

}
