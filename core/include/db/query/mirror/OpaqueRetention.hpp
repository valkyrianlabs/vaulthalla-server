#pragma once

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// How long a copy whose link has ended is kept, the database side (#554, migration 196; mirror/opaque/Retention.hpp
// decides, this stores). Per linked server: opaque_peer_retention. Per copy, on the server that holds it: opaque_vault's
// owner_retain_days and overrides. Trusted primitives: callers authorize. Nothing here is a name, a path or key material.
namespace vh::db::query::mirror {

// A linked server's settings here (defaults when nothing was set: no ask, removals followed, no own period, hold).
struct OpaquePeerRetention {
    uint32_t peer_id{};
    std::optional<uint32_t> ask_days{};   // as key owner: the days asked of that server for its copies (nullopt: off)
    bool keep_removed{false};             // as holder: keep that server's copies it asks to remove
    std::optional<uint32_t> own_days{};   // as holder: this server's own period (nullopt: none)
    std::string at_end{"hold"};           // as holder: discard | hold
    bool set{false};                      // a row exists (someone set something)
    std::optional<uint32_t> set_by{};
    std::optional<std::time_t> set_at{};
};

// A copy held here (an opaque vault), as its retention needs it.
struct OpaqueCopyRetention {
    uint32_t vault_id{};
    std::optional<uint32_t> peer_id{};            // its newest host row's linked server (nullopt: no row names it)
    std::optional<uint32_t> owner_ask{};          // the key owner's ask as last received (nullopt: off)
    std::optional<bool> keep_removed{};           // this server's per-copy overrides (nullopt: the linked server's)
    bool own_days_override{false};
    std::optional<uint32_t> own_days{};           // with the override: the copy's own period (nullopt: none)
    std::optional<std::string> at_end{};
    std::optional<std::time_t> closed_at{};
};

class OpaqueRetention {
public:
    [[nodiscard]] static OpaquePeerRetention peer(uint32_t peerId);
    // Writes the whole row (upsert), `setBy` and now recorded.
    static void setPeer(const OpaquePeerRetention& settings, std::optional<uint32_t> setBy);

    // nullopt when `vaultId` is not an opaque vault.
    [[nodiscard]] static std::optional<OpaqueCopyRetention> copy(uint32_t vaultId);
    // The per-copy overrides (the whole set, as given).
    static void setCopy(const OpaqueCopyRetention& overrides);
    // The key owner's ask as received (nullopt or 0: off).
    static void setOwnerAsk(uint32_t vaultId, std::optional<uint32_t> days);
    // Every opaque vault here that is closed, oldest closed first: what the retention sweeper looks at.
    [[nodiscard]] static std::vector<uint32_t> closedCopies();
};

}
