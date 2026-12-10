#include "db/query/mirror/OpaqueRetention.hpp"

#include "db/Transactions.hpp"
#include "ops/Error.hpp"

#include <pqxx/pqxx>

namespace vh::db::query::mirror {

namespace opaque_retention_query {

template <class T>
std::optional<T> optField(const pqxx::field_ref f) {
    if (f.is_null()) return std::nullopt;
    return f.as<T>();
}

std::optional<std::time_t> optionalTime(const pqxx::field_ref f) {
    if (f.is_null()) return std::nullopt;
    return static_cast<std::time_t>(f.as<int64_t>());
}

std::optional<uint32_t> positive(const std::optional<uint32_t> days) {
    if (!days || *days == 0) return std::nullopt;
    return days;
}

}

OpaquePeerRetention OpaqueRetention::peer(const uint32_t peerId) {
    using namespace opaque_retention_query;
    return Transactions::exec("mirror::OpaqueRetention::peer", [&](pqxx::work& txn) {
        OpaquePeerRetention out;
        out.peer_id = peerId;
        const auto res = txn.exec("SELECT ask_days, keep_removed, own_days, at_end, set_by, "
                                  "  EXTRACT(EPOCH FROM set_at)::BIGINT FROM opaque_peer_retention WHERE peer_id = $1",
                                  pqxx::params{peerId});
        if (res.empty()) return out;
        const auto row = res[0];
        out.ask_days = optField<uint32_t>(row[0]);
        out.keep_removed = row[1].as<bool>();
        out.own_days = optField<uint32_t>(row[2]);
        out.at_end = row[3].as<std::string>();
        out.set = true;
        out.set_by = optField<uint32_t>(row[4]);
        out.set_at = optionalTime(row[5]);
        return out;
    });
}

void OpaqueRetention::setPeer(const OpaquePeerRetention& s, const std::optional<uint32_t> setBy) {
    using namespace opaque_retention_query;
    Transactions::exec("mirror::OpaqueRetention::setPeer", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO opaque_peer_retention (peer_id, ask_days, keep_removed, own_days, at_end, set_by, set_at) "
                 "VALUES ($1, $2, $3, $4, $5, $6, CURRENT_TIMESTAMP) "
                 "ON CONFLICT (peer_id) DO UPDATE SET ask_days = EXCLUDED.ask_days, "
                 "  keep_removed = EXCLUDED.keep_removed, own_days = EXCLUDED.own_days, at_end = EXCLUDED.at_end, "
                 "  set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at",
                 pqxx::params{s.peer_id, positive(s.ask_days), s.keep_removed, s.own_days, s.at_end, setBy});
    });
}

std::optional<OpaqueCopyRetention> OpaqueRetention::copy(const uint32_t vaultId) {
    using namespace opaque_retention_query;
    return Transactions::exec("mirror::OpaqueRetention::copy", [&](pqxx::work& txn) -> std::optional<OpaqueCopyRetention> {
        const auto res = txn.exec(
            "SELECT o.owner_retain_days, o.keep_removed, o.own_days_override, o.own_days, o.at_end, "
            "  EXTRACT(EPOCH FROM o.closed_at)::BIGINT, "
            "  (SELECT l.peer_id FROM opaque_link l WHERE l.side = 'host' AND l.vault_id = o.vault_id "
            "   ORDER BY l.id DESC LIMIT 1) "
            "FROM opaque_vault o WHERE o.vault_id = $1",
            pqxx::params{vaultId});
        if (res.empty()) return std::nullopt;
        const auto row = res[0];
        OpaqueCopyRetention out;
        out.vault_id = vaultId;
        out.owner_ask = optField<uint32_t>(row[0]);
        out.keep_removed = optField<bool>(row[1]);
        out.own_days_override = row[2].as<bool>();
        out.own_days = optField<uint32_t>(row[3]);
        out.at_end = optField<std::string>(row[4]);
        out.closed_at = optionalTime(row[5]);
        out.peer_id = optField<uint32_t>(row[6]);
        return out;
    });
}

void OpaqueRetention::setCopy(const OpaqueCopyRetention& c) {
    Transactions::exec("mirror::OpaqueRetention::setCopy", [&](pqxx::work& txn) {
        if (txn.exec("UPDATE opaque_vault SET keep_removed = $2, own_days_override = $3, own_days = $4, at_end = $5 "
                     "WHERE vault_id = $1",
                     pqxx::params{c.vault_id, c.keep_removed, c.own_days_override,
                                  c.own_days_override ? c.own_days : std::nullopt, c.at_end})
                .affected_rows() == 0)
            throw ops::NotFound("no opaque vault " + std::to_string(c.vault_id));
    });
}

void OpaqueRetention::setOwnerAsk(const uint32_t vaultId, const std::optional<uint32_t> days) {
    using namespace opaque_retention_query;
    Transactions::exec("mirror::OpaqueRetention::setOwnerAsk", [&](pqxx::work& txn) {
        txn.exec("UPDATE opaque_vault SET owner_retain_days = $2 WHERE vault_id = $1",
                 pqxx::params{vaultId, positive(days)});
    });
}

std::vector<uint32_t> OpaqueRetention::closedCopies() {
    return Transactions::exec("mirror::OpaqueRetention::closedCopies", [&](pqxx::work& txn) {
        std::vector<uint32_t> out;
        for (const auto row : txn.exec("SELECT vault_id FROM opaque_vault WHERE closed_at IS NOT NULL "
                                       "ORDER BY closed_at, vault_id"))
            out.push_back(row[0].as<uint32_t>());
        return out;
    });
}

}
