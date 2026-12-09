#include "vault/opaque/Gate.hpp"

#include "db/Transactions.hpp"

#include <fmt/format.h>
#include <pqxx/pqxx>

#include <atomic>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <utility>

namespace vh::vault::opaque {

namespace opaque_gate_detail {

struct Gate {
    std::shared_mutex mutex;
    std::set<uint32_t> vaults;
};

Gate& gate() {
    static Gate g;
    return g;
}

std::atomic<bool> anyOpaque{false};
thread_local std::optional<uint32_t> raisedOnThisThread;

void publish(std::set<uint32_t> next) {
    auto& g = gate();
    std::unique_lock lock(g.mutex);
    g.vaults = std::move(next);
    anyOpaque.store(!g.vaults.empty(), std::memory_order_release);
}

}

Refused::Refused(const uint32_t vaultId, const std::string_view operation)
    : vh::ops::Refused(std::string(kCode),
                       fmt::format("vault {} is an opaque vault: this node holds its ciphertext only, without "
                                   "usable keys, and can't {}", vaultId, operation)),
      vault_id(vaultId) {
    opaque_gate_detail::raisedOnThisThread = vaultId;
}

std::optional<uint32_t> takeRaisedOnThisThread() noexcept {
    return std::exchange(opaque_gate_detail::raisedOnThisThread, std::nullopt);
}

bool any() noexcept { return opaque_gate_detail::anyOpaque.load(std::memory_order_acquire); }

bool isOpaque(const uint32_t vaultId) noexcept {
    if (!any() || vaultId == 0) return false;
    auto& g = opaque_gate_detail::gate();
    std::shared_lock lock(g.mutex);
    return g.vaults.contains(vaultId);
}

void raise(const uint32_t vaultId, const std::string_view operation) { throw Refused(vaultId, operation); }

void refuse(const uint32_t vaultId, const std::string_view operation) {
    if (isOpaque(vaultId)) raise(vaultId, operation);
}

std::vector<uint32_t> vaults() {
    auto& g = opaque_gate_detail::gate();
    std::shared_lock lock(g.mutex);
    return {g.vaults.begin(), g.vaults.end()};
}

void reload() {
    std::set<uint32_t> next;
    db::Transactions::exec("opaque::Gate::reload", [&](pqxx::work& txn) {
        for (const auto& row : txn.exec("SELECT vault_id FROM opaque_vault")) next.insert(row[0].as<uint32_t>());
    });
    opaque_gate_detail::publish(std::move(next));
}

void published(const uint32_t vaultId) {
    auto& g = opaque_gate_detail::gate();
    std::unique_lock lock(g.mutex);
    g.vaults.insert(vaultId);
    opaque_gate_detail::anyOpaque.store(true, std::memory_order_release);
}

void retired(const uint32_t vaultId) {
    auto& g = opaque_gate_detail::gate();
    std::unique_lock lock(g.mutex);
    g.vaults.erase(vaultId);
    opaque_gate_detail::anyOpaque.store(!g.vaults.empty(), std::memory_order_release);
}

void resetForTesting() noexcept { opaque_gate_detail::publish({}); }

}
