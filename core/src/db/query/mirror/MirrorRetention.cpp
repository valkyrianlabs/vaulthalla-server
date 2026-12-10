#include "db/query/mirror/MirrorRetention.hpp"

#include "db/Transactions.hpp"
#include "ops/Error.hpp"

#include <pqxx/pqxx>

namespace vh::db::query::mirror {

namespace mirror_retention_query {

template <class T>
std::optional<T> optField(const pqxx::field_ref f) {
    if (f.is_null()) return std::nullopt;
    return f.as<T>();
}

std::optional<std::time_t> optTime(const pqxx::field_ref f) {
    if (f.is_null()) return std::nullopt;
    return static_cast<std::time_t>(f.as<int64_t>());
}

std::optional<uint32_t> positive(const std::optional<uint32_t> days) {
    if (!days || *days == 0) return std::nullopt;
    return days;
}

std::optional<int64_t> epoch(const std::optional<std::time_t> t) {
    if (!t) return std::nullopt;
    return static_cast<int64_t>(*t);
}

// holder_keep_removed, holder_days, holder_at_end, holder_reported_at at `first`.
std::optional<HolderReport> reportAt(const pqxx::row_ref row, const int first) {
    if (row[first + 3].is_null() || row[first + 2].is_null()) return std::nullopt;
    HolderReport r;
    r.keep_removed = row[first].is_null() ? false : row[first].as<bool>();
    r.days = optField<uint32_t>(row[first + 1]);
    r.at_end = row[first + 2].as<std::string>();
    return r;
}

}

// ---- per linked server -----------------------------------------------------------------------------------------------

MirrorPeerRetention MirrorRetention::peer(const uint32_t peerId) {
    using namespace mirror_retention_query;
    return Transactions::exec("mirror::MirrorRetention::peer", [&](pqxx::work& txn) {
        MirrorPeerRetention out;
        out.peer_id = peerId;
        const auto res = txn.exec(
            "SELECT p.keep_vaults, p.keep_vaults_set_at IS NOT NULL, r.peer_id IS NOT NULL, r.ask_days, r.own_days, "
            "  r.at_end, r.set_by, EXTRACT(EPOCH FROM r.set_at)::BIGINT "
            "FROM peer p LEFT JOIN mirror_peer_retention r ON r.peer_id = p.id WHERE p.id = $1",
            pqxx::params{peerId});
        if (res.empty()) return out;
        const auto row = res[0];
        out.keep_removed = row[0].as<bool>();
        out.keep_removed_set = row[1].as<bool>();
        out.set = row[2].as<bool>();
        if (!out.set) return out;
        out.ask_days = optField<uint32_t>(row[3]);
        out.own_days = optField<uint32_t>(row[4]);
        out.at_end = row[5].as<std::string>();
        out.set_by = optField<uint32_t>(row[6]);
        out.set_at = optTime(row[7]);
        return out;
    });
}

void MirrorRetention::setPeer(const MirrorPeerRetention& s, const std::optional<uint32_t> setBy) {
    using namespace mirror_retention_query;
    Transactions::exec("mirror::MirrorRetention::setPeer", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO mirror_peer_retention (peer_id, ask_days, own_days, at_end, set_by, set_at) "
                 "VALUES ($1, $2, $3, $4, $5, CURRENT_TIMESTAMP) "
                 "ON CONFLICT (peer_id) DO UPDATE SET ask_days = EXCLUDED.ask_days, own_days = EXCLUDED.own_days, "
                 "  at_end = EXCLUDED.at_end, set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at",
                 pqxx::params{s.peer_id, positive(s.ask_days), s.own_days, s.at_end, setBy});
        // The keep-removed switch is peer.keep_vaults (vh mirror keep-removed): written only when it changes.
        txn.exec("UPDATE peer SET keep_vaults = $2, keep_vaults_set_by = $3, keep_vaults_set_at = CURRENT_TIMESTAMP "
                 "WHERE id = $1 AND keep_vaults IS DISTINCT FROM $2",
                 pqxx::params{s.peer_id, s.keep_removed, setBy});
    });
}

// ---- the mirror node -------------------------------------------------------------------------------------------------

std::optional<MirrorCopyRetention> MirrorRetention::copy(const uint32_t vaultId) {
    using namespace mirror_retention_query;
    return Transactions::exec("mirror::MirrorRetention::copy", [&](pqxx::work& txn) -> std::optional<MirrorCopyRetention> {
        const auto res = txn.exec(
            "SELECT peer_id, role, core_ask_days, keep_removed, own_days_override, own_days, at_end, "
            "  EXTRACT(EPOCH FROM orphaned_at)::BIGINT "
            "FROM mirror_vault WHERE vault_id = $1 AND role IN ('mirror', 'orphaned')",
            pqxx::params{vaultId});
        if (res.empty()) return std::nullopt;
        const auto row = res[0];
        MirrorCopyRetention out;
        out.vault_id = vaultId;
        out.peer_id = row[0].as<uint32_t>();
        out.role = row[1].as<std::string>();
        out.core_ask = optField<uint32_t>(row[2]);
        out.keep_removed = optField<bool>(row[3]);
        out.own_days_override = row[4].as<bool>();
        out.own_days = optField<uint32_t>(row[5]);
        out.at_end = optField<std::string>(row[6]);
        // The clock only while orphaned (a relinked row keeps no stale start).
        if (out.role == "orphaned") out.orphaned_at = optTime(row[7]);
        return out;
    });
}

void MirrorRetention::setCopy(const MirrorCopyRetention& c) {
    Transactions::exec("mirror::MirrorRetention::setCopy", [&](pqxx::work& txn) {
        if (txn.exec("UPDATE mirror_vault SET keep_removed = $2, own_days_override = $3, own_days = $4, at_end = $5, "
                     "  updated_at = CURRENT_TIMESTAMP "
                     "WHERE vault_id = $1 AND role IN ('mirror', 'orphaned')",
                     pqxx::params{c.vault_id, c.keep_removed, c.own_days_override,
                                  c.own_days_override ? c.own_days : std::nullopt, c.at_end})
                .affected_rows() == 0)
            throw ops::NotFound("vault " + std::to_string(c.vault_id) + " is not held here as another server's mirror");
    });
}

bool MirrorRetention::setCoreAsk(const uint32_t vaultId, const std::optional<uint32_t> days) {
    using namespace mirror_retention_query;
    return Transactions::exec("mirror::MirrorRetention::setCoreAsk", [&](pqxx::work& txn) {
        return txn.exec("UPDATE mirror_vault SET core_ask_days = $2 WHERE vault_id = $1 AND role IN ('mirror', 'orphaned')",
                        pqxx::params{vaultId, positive(days)})
                   .affected_rows() > 0;
    });
}

std::vector<uint32_t> MirrorRetention::orphanedCopies() {
    return Transactions::exec("mirror::MirrorRetention::orphanedCopies", [&](pqxx::work& txn) {
        std::vector<uint32_t> out;
        for (const auto row : txn.exec("SELECT vault_id FROM mirror_vault WHERE role = 'orphaned' "
                                       "ORDER BY orphaned_at NULLS LAST, vault_id"))
            out.push_back(row[0].as<uint32_t>());
        return out;
    });
}

std::optional<std::string> MirrorRetention::busy(const uint32_t vaultId) {
    return Transactions::exec("mirror::MirrorRetention::busy", [&](pqxx::work& txn) -> std::optional<std::string> {
        const pqxx::params v{vaultId};
        if (!txn.exec("SELECT 1 FROM mirror_relink WHERE vault_id = $1 AND phase IN ('requested', 'accepted', 'open', "
                      "'proposed', 'approved', 'prepared', 'bring', 'copying') LIMIT 1", v)
                 .empty())
            return std::string("a relink of it is open");
        if (!txn.exec("SELECT 1 FROM mirror_copy WHERE source_vault_id = $1 AND state = 'running' LIMIT 1", v).empty())
            return std::string("a copy of it is being made (vh mirror detach --copy)");
        if (!txn.exec("SELECT 1 FROM mirror_offer o JOIN vault x ON x.uid = o.vault_uid WHERE x.id = $1 "
                      "  AND o.finished_at IS NULL LIMIT 1", v)
                 .empty())
            return std::string("a start of it is in progress");
        if (!txn.exec("SELECT 1 FROM mirror_switch WHERE vault_id = $1 AND ended_at IS NULL LIMIT 1", v).empty())
            return std::string("a planned switch of it is open");
        return std::nullopt;
    });
}

// ---- the core --------------------------------------------------------------------------------------------------------

std::optional<MirrorCoreAsk> MirrorRetention::core(const uint32_t vaultId) {
    using namespace mirror_retention_query;
    return Transactions::exec("mirror::MirrorRetention::core", [&](pqxx::work& txn) -> std::optional<MirrorCoreAsk> {
        const auto res = txn.exec(
            "SELECT peer_id, ask_days, ask_override, ask_told, holder_keep_removed, holder_days, holder_at_end, "
            "  EXTRACT(EPOCH FROM holder_reported_at)::BIGINT "
            "FROM mirror_vault WHERE vault_id = $1 AND role = 'core'",
            pqxx::params{vaultId});
        if (res.empty()) return std::nullopt;
        const auto row = res[0];
        MirrorCoreAsk out;
        out.vault_id = vaultId;
        out.peer_id = row[0].as<uint32_t>();
        out.ask_days = optField<uint32_t>(row[1]);
        out.ask_override = row[2].as<bool>();
        out.ask_told = optField<uint32_t>(row[3]);
        out.holder = reportAt(row, 4);
        out.holder_reported_at = optTime(row[7]);
        return out;
    });
}

bool MirrorRetention::setAsk(const uint32_t vaultId, const std::optional<uint32_t> days, const bool override) {
    using namespace mirror_retention_query;
    return Transactions::exec("mirror::MirrorRetention::setAsk", [&](pqxx::work& txn) {
        return txn.exec("UPDATE mirror_vault SET ask_days = CASE WHEN $3::boolean THEN $2::integer END, "
                        "  ask_override = $3, updated_at = CURRENT_TIMESTAMP WHERE vault_id = $1 AND role = 'core'",
                        pqxx::params{vaultId, positive(days), override})
                   .affected_rows() > 0;
    });
}

void MirrorRetention::recordTold(const uint32_t vaultId, const uint32_t told, const std::optional<HolderReport>& report) {
    Transactions::exec("mirror::MirrorRetention::recordTold", [&](pqxx::work& txn) {
        txn.exec("UPDATE mirror_vault SET ask_told = $2 WHERE vault_id = $1 AND role = 'core'",
                 pqxx::params{vaultId, told});
        if (report)
            txn.exec("UPDATE mirror_vault SET holder_keep_removed = $2, holder_days = $3, holder_at_end = $4, "
                     "  holder_reported_at = CURRENT_TIMESTAMP WHERE vault_id = $1 AND role = 'core'",
                     pqxx::params{vaultId, report->keep_removed, report->days, report->at_end});
    });
}

// ---- offers ----------------------------------------------------------------------------------------------------------

MirrorOfferRetention MirrorRetention::offer(const uint32_t offerId) {
    using namespace mirror_retention_query;
    return Transactions::exec("mirror::MirrorRetention::offer", [&](pqxx::work& txn) {
        MirrorOfferRetention out;
        const auto res = txn.exec(
            "SELECT retain_days, holder_keep_removed, holder_days, holder_at_end, "
            "  EXTRACT(EPOCH FROM holder_reported_at)::BIGINT, EXTRACT(EPOCH FROM copy_discard_at)::BIGINT "
            "FROM mirror_offer WHERE id = $1",
            pqxx::params{offerId});
        if (res.empty()) return out;
        const auto row = res[0];
        out.retain_days = optField<uint32_t>(row[0]);
        out.holder = reportAt(row, 1);
        out.holder_reported_at = optTime(row[4]);
        out.copy_discard_at = optTime(row[5]);
        return out;
    });
}

void MirrorRetention::setOfferAsk(const uint32_t offerId, const std::optional<uint32_t> days) {
    Transactions::exec("mirror::MirrorRetention::setOfferAsk", [&](pqxx::work& txn) {
        txn.exec("UPDATE mirror_offer SET retain_days = $2 WHERE id = $1", pqxx::params{offerId, days});
    });
}

void MirrorRetention::recordOfferReport(const uint32_t offerId, const HolderReport& r) {
    using namespace mirror_retention_query;
    Transactions::exec("mirror::MirrorRetention::recordOfferReport", [&](pqxx::work& txn) {
        txn.exec("UPDATE mirror_offer SET holder_keep_removed = $2, holder_days = $3, holder_at_end = $4, "
                 "  holder_reported_at = CURRENT_TIMESTAMP, copy_discard_at = to_timestamp($5::bigint) "
                 "WHERE id = $1 AND side = 'core'",
                 pqxx::params{offerId, r.keep_removed, r.days, r.at_end, epoch(r.discard_at)});
    });
}

}
