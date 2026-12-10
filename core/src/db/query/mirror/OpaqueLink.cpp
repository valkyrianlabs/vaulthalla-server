#include "db/query/mirror/OpaqueLink.hpp"

#include "db/Transactions.hpp"
#include "ops/Error.hpp"

#include <pqxx/pqxx>

namespace vh::db::query::mirror {

namespace opaque_link_query {

constexpr const char* kColumns = R"SQL(
    id, link_uid::text AS link_uid, side, peer_id, vault_uid::text AS vault_uid, vault_id, display_name, size_bytes,
    retention, retention_override, owner_node_id, owner_key_fingerprint, state, notify, reason, detail, started_by,
    decided_by, attempts, last_error, remove_copy, copy_outcome, purge_copy,
    EXTRACT(EPOCH FROM created_at)::BIGINT AS created_at, EXTRACT(EPOCH FROM updated_at)::BIGINT AS updated_at,
    EXTRACT(EPOCH FROM expires_at)::BIGINT AS expires_at, EXTRACT(EPOCH FROM linked_at)::BIGINT AS linked_at,
    EXTRACT(EPOCH FROM finished_at)::BIGINT AS finished_at, retain_days, retain_days_override, retain_days_told,
    holder_keep_removed, holder_days, holder_at_end, EXTRACT(EPOCH FROM holder_reported_at)::BIGINT AS holder_reported_at,
    EXTRACT(EPOCH FROM copy_discard_at)::BIGINT AS copy_discard_at
)SQL";

std::string select(const std::string& where) { return std::string("SELECT ") + kColumns + " FROM opaque_link " + where; }

bool finishedState(const std::string& s) {
    return s == "declined" || s == "cancelled" || s == "expired" || s == "failed" || s == "ended" || s == "removed";
}

template <class T, class Field>
std::optional<T> opt(const Field& f) {
    if (f.is_null()) return std::nullopt;
    return f.template as<T>();
}

std::optional<std::time_t> optTime(const pqxx::field_ref f) {
    if (f.is_null()) return std::nullopt;
    return static_cast<std::time_t>(f.as<int64_t>());
}

OpaqueLink linkFrom(const pqxx::row_ref row) {
    OpaqueLink l;
    l.id = row["id"].as<uint32_t>();
    l.link_uid = row["link_uid"].as<std::string>();
    l.side = row["side"].as<std::string>();
    l.peer_id = row["peer_id"].as<uint32_t>();
    l.vault_uid = vh::crypto::id::fromUuid(row["vault_uid"].as<std::string>());
    l.vault_id = opt<uint32_t>(row["vault_id"]);
    l.display_name = row["display_name"].as<std::string>();
    l.size_bytes = row["size_bytes"].as<uint64_t>();
    l.retention = row["retention"].as<uint32_t>();
    l.retention_override = row["retention_override"].as<bool>();
    l.owner_node_id = row["owner_node_id"].as<std::string>();
    l.owner_key_fingerprint = row["owner_key_fingerprint"].as<std::string>();
    l.state = row["state"].as<std::string>();
    l.notify = row["notify"].as<bool>();
    l.reason = opt<std::string>(row["reason"]);
    l.detail = opt<std::string>(row["detail"]);
    l.started_by = opt<uint32_t>(row["started_by"]);
    l.decided_by = opt<uint32_t>(row["decided_by"]);
    l.attempts = row["attempts"].as<uint32_t>();
    l.last_error = opt<std::string>(row["last_error"]);
    l.remove_copy = opt<bool>(row["remove_copy"]);
    l.copy_outcome = opt<std::string>(row["copy_outcome"]);
    l.purge_copy = opt<std::string>(row["purge_copy"]);
    l.created_at = static_cast<std::time_t>(row["created_at"].as<int64_t>());
    l.updated_at = static_cast<std::time_t>(row["updated_at"].as<int64_t>());
    l.expires_at = static_cast<std::time_t>(row["expires_at"].as<int64_t>());
    l.linked_at = optTime(row["linked_at"]);
    l.finished_at = optTime(row["finished_at"]);
    l.retain_days = opt<uint32_t>(row["retain_days"]);
    l.retain_days_override = row["retain_days_override"].as<bool>();
    l.retain_days_told = opt<uint32_t>(row["retain_days_told"]);
    l.holder_keep_removed = opt<bool>(row["holder_keep_removed"]);
    l.holder_days = opt<uint32_t>(row["holder_days"]);
    l.holder_at_end = opt<std::string>(row["holder_at_end"]);
    l.holder_reported_at = optTime(row["holder_reported_at"]);
    l.copy_discard_at = optTime(row["copy_discard_at"]);
    return l;
}

std::optional<std::string> clipped(const std::optional<std::string>& s, const std::size_t max) {
    if (!s) return std::nullopt;
    return s->size() > max ? s->substr(0, max) : *s;
}

std::optional<OpaqueLink> one(pqxx::transaction_base& txn, const std::string& where, const pqxx::params& params) {
    const auto res = txn.exec(select(where), params);
    if (res.empty()) return std::nullopt;
    return linkFrom(res[0]);
}

std::vector<OpaqueLink> many(pqxx::transaction_base& txn, const std::string& where, const pqxx::params& params) {
    std::vector<OpaqueLink> out;
    for (const auto row : txn.exec(select(where), params)) out.push_back(linkFrom(row));
    return out;
}

}

OpaqueLink OpaqueLinks::insert(const OpaqueLink& in) {
    return Transactions::exec("mirror::OpaqueLinks::insert", [&](pqxx::work& txn) { return insert(txn, in); });
}

OpaqueLink OpaqueLinks::insert(pqxx::transaction_base& txn, const OpaqueLink& in) {
    using namespace opaque_link_query;
    if (in.side != "core" && in.side != "host") throw ops::Invalid("an opaque link's side is core or host");
    const auto res = txn.exec(
        "INSERT INTO opaque_link (link_uid, side, peer_id, vault_uid, vault_id, display_name, size_bytes, retention, "
        "  retention_override, owner_node_id, owner_key_fingerprint, state, notify, reason, detail, started_by, "
        "  decided_by, expires_at, finished_at, linked_at, retain_days, retain_days_override) "
        "VALUES ($1::uuid, $2, $3, $4::uuid, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, "
        "  to_timestamp($18::bigint), CASE WHEN $19 THEN CURRENT_TIMESTAMP END, "
        "  CASE WHEN $12 = 'linked' THEN CURRENT_TIMESTAMP END, $20, $21) "
        "ON CONFLICT DO NOTHING RETURNING id",
        pqxx::params{in.link_uid, in.side, in.peer_id, vh::crypto::id::toUuid(in.vault_uid), in.vault_id,
                     in.display_name, static_cast<int64_t>(in.size_bytes), in.retention, in.retention_override,
                     in.owner_node_id, in.owner_key_fingerprint, in.state, in.notify, clipped(in.reason, 64),
                     clipped(in.detail, 2000), in.started_by, in.decided_by, static_cast<int64_t>(in.expires_at),
                     finishedState(in.state), in.retain_days, in.retain_days_override});
    if (res.empty()) throw ops::Conflict("an offer or link of this vault with that server is open already");
    return *one(txn, "WHERE id = $1", pqxx::params{res.one_field_ref().as<uint32_t>()});
}

std::optional<OpaqueLink> OpaqueLinks::byId(const uint32_t id) {
    return Transactions::exec("mirror::OpaqueLinks::byId", [&](pqxx::work& txn) {
        return opaque_link_query::one(txn, "WHERE id = $1", pqxx::params{id});
    });
}

std::optional<OpaqueLink> OpaqueLinks::byUid(const std::string& linkUid, const std::string& side) {
    return Transactions::exec("mirror::OpaqueLinks::byUid", [&](pqxx::work& txn) {
        return opaque_link_query::one(txn, "WHERE link_uid = $1::uuid AND side = $2", pqxx::params{linkUid, side});
    });
}

std::vector<OpaqueLink> OpaqueLinks::list(const std::string& side, const bool openOnly) {
    return Transactions::exec("mirror::OpaqueLinks::list", [&](pqxx::work& txn) {
        return opaque_link_query::many(txn,
                                       "WHERE ($1 = '' OR side = $1) AND (NOT $2 OR finished_at IS NULL) "
                                       "ORDER BY id DESC LIMIT 500",
                                       pqxx::params{side, openOnly});
    });
}

std::vector<OpaqueLink> OpaqueLinks::forVault(const uint32_t vaultId, const std::string& side) {
    return Transactions::exec("mirror::OpaqueLinks::forVault", [&](pqxx::work& txn) {
        return opaque_link_query::many(txn, "WHERE vault_id = $1 AND side = $2 ORDER BY id DESC LIMIT 200",
                                       pqxx::params{vaultId, side});
    });
}

std::optional<OpaqueLink> OpaqueLinks::open(const vh::crypto::id::ObjectUid& vaultUid, const uint32_t peerId,
                                            const std::string& side) {
    return Transactions::exec("mirror::OpaqueLinks::open", [&](pqxx::work& txn) {
        return opaque_link_query::one(txn,
                                      "WHERE vault_uid = $1::uuid AND peer_id = $2 AND side = $3 "
                                      "AND finished_at IS NULL",
                                      pqxx::params{vh::crypto::id::toUuid(vaultUid), peerId, side});
    });
}

bool OpaqueLinks::anyOpenAsCore(const uint32_t vaultId) {
    return Transactions::exec("mirror::OpaqueLinks::anyOpenAsCore", [&](pqxx::work& txn) {
        return !txn.exec("SELECT 1 FROM opaque_link WHERE vault_id = $1 AND side = 'core' AND finished_at IS NULL "
                         "LIMIT 1",
                         pqxx::params{vaultId})
                    .empty();
    });
}

std::vector<OpaqueLink> OpaqueLinks::copiesOf(const uint32_t vaultId) {
    return Transactions::exec("mirror::OpaqueLinks::copiesOf", [&](pqxx::work& txn) {
        return opaque_link_query::many(txn,
                                       "WHERE vault_id = $1 AND side = 'core' AND state IN ('offered', 'linked') "
                                       "ORDER BY id",
                                       pqxx::params{vaultId});
    });
}

bool OpaqueLinks::anyLinkedAsCore(const uint32_t vaultId) {
    return Transactions::exec("mirror::OpaqueLinks::anyLinkedAsCore", [&](pqxx::work& txn) {
        return !txn.exec("SELECT 1 FROM opaque_link WHERE vault_id = $1 AND side = 'core' AND state = 'linked' LIMIT 1",
                         pqxx::params{vaultId})
                    .empty();
    });
}

std::vector<OpaqueLink> OpaqueLinks::publishable() {
    return Transactions::exec("mirror::OpaqueLinks::publishable", [&](pqxx::work& txn) {
        return opaque_link_query::many(txn,
                                       "WHERE side = 'core' AND state = 'linked' AND vault_id IN "
                                       "(SELECT id FROM vault WHERE deleted_at IS NULL) ORDER BY id",
                                       pqxx::params{});
    });
}

std::vector<OpaqueLink> OpaqueLinks::openOfUnlinkedPeers() {
    return Transactions::exec("mirror::OpaqueLinks::openOfUnlinkedPeers", [&](pqxx::work& txn) {
        return opaque_link_query::many(txn,
                                       "WHERE finished_at IS NULL AND peer_id NOT IN "
                                       "(SELECT id FROM peer WHERE revoked_at IS NULL) ORDER BY id",
                                       pqxx::params{});
    });
}

std::vector<OpaqueLink> OpaqueLinks::removedByHost() {
    return Transactions::exec("mirror::OpaqueLinks::removedByHost", [&](pqxx::work& txn) {
        return opaque_link_query::many(txn,
                                       "WHERE side = 'core' AND state = 'ended' AND reason = 'host_removed' AND NOT EXISTS "
                                       "(SELECT 1 FROM opaque_link n WHERE n.side = 'core' AND n.state = 'linked' "
                                       "  AND n.vault_uid = opaque_link.vault_uid AND n.peer_id = opaque_link.peer_id "
                                       "  AND n.id > opaque_link.id) "
                                       "ORDER BY id",
                                       pqxx::params{});
    });
}

std::size_t OpaqueLinks::setPurgeCopy(const uint32_t vaultId, const std::optional<std::string>& choice) {
    return Transactions::exec("mirror::OpaqueLinks::setPurgeCopy", [&](pqxx::work& txn) {
        return static_cast<std::size_t>(
            txn.exec("UPDATE opaque_link SET purge_copy = $2, updated_at = CURRENT_TIMESTAMP "
                     "WHERE vault_id = $1 AND side = 'core' AND state IN ('offered', 'linked') "
                     "  AND purge_copy IS DISTINCT FROM $2",
                     pqxx::params{vaultId, choice})
                .affected_rows());
    });
}

std::vector<OpaqueLink> OpaqueLinks::withWork() {
    return Transactions::exec("mirror::OpaqueLinks::withWork", [&](pqxx::work& txn) {
        return opaque_link_query::many(txn, "WHERE (finished_at IS NULL AND state <> 'linked') OR notify ORDER BY id",
                                       pqxx::params{});
    });
}

std::optional<OpaqueLink> OpaqueLinks::transition(const uint32_t id, const std::vector<std::string>& from,
                                                  const Change& c) {
    using namespace opaque_link_query;
    std::string states = "{";
    for (const auto& s : from) states += (states.size() > 1 ? "," : "") + s;
    states += "}";
    return Transactions::exec("mirror::OpaqueLinks::transition", [&](pqxx::work& txn) -> std::optional<OpaqueLink> {
        const auto res = txn.exec(
            "UPDATE opaque_link SET state = $3, notify = $4, reason = COALESCE($5, reason), "
            "  detail = COALESCE($6, detail), decided_by = COALESCE($7, decided_by), vault_id = COALESCE($8, vault_id), "
            "  updated_at = CURRENT_TIMESTAMP, finished_at = CASE WHEN $9 THEN CURRENT_TIMESTAMP END, "
            "  linked_at = CASE WHEN $3 = 'linked' THEN COALESCE(linked_at, CURRENT_TIMESTAMP) ELSE linked_at END, "
            "  remove_copy = COALESCE($10, remove_copy), copy_outcome = COALESCE($11, copy_outcome), "
            "  purge_copy = CASE WHEN $3 IN ('offered', 'linked') THEN purge_copy END, "
            "  attempts = 0, last_error = NULL "
            "WHERE id = $1 AND state = ANY($2::text[]) RETURNING id",
            pqxx::params{id, states, c.to, c.notify, clipped(c.reason, 64), clipped(c.detail, 2000), c.decided_by,
                         c.vault_id, finishedState(c.to), c.remove_copy, c.copy_outcome});
        if (res.empty()) return std::nullopt;
        if (c.drop_publish) {
            // The link is no longer published to: what only its publishing needed goes with it (a delivery under way
            // waits on the row lock taken above and then finds it not linked: OpaqueLinkPublish writes nothing).
            txn.exec("DELETE FROM opaque_link_object WHERE link_id = $1", pqxx::params{id});
            txn.exec("DELETE FROM opaque_link_publish WHERE link_id = $1", pqxx::params{id});
        }
        return one(txn, "WHERE id = $1", pqxx::params{id});
    });
}

bool OpaqueLinks::told(const uint32_t id, const std::string& state) {
    return Transactions::exec("mirror::OpaqueLinks::told", [&](pqxx::work& txn) {
        return txn.exec("UPDATE opaque_link SET notify = FALSE, attempts = 0, last_error = NULL, "
                        "  updated_at = CURRENT_TIMESTAMP WHERE id = $1 AND state = $2 AND notify",
                        pqxx::params{id, state})
                   .affected_rows() > 0;
    });
}

void OpaqueLinks::noteAttempt(const uint32_t id, const std::string& error) {
    Transactions::exec("mirror::OpaqueLinks::noteAttempt", [&](pqxx::work& txn) {
        txn.exec("UPDATE opaque_link SET attempts = attempts + 1, last_error = $2, updated_at = CURRENT_TIMESTAMP "
                 "WHERE id = $1",
                 pqxx::params{id, opaque_link_query::clipped(error, 2000)});
    });
}

std::size_t OpaqueLinks::dropNotices(const uint32_t peerId) {
    return Transactions::exec("mirror::OpaqueLinks::dropNotices", [&](pqxx::work& txn) {
        return static_cast<std::size_t>(
            txn.exec("UPDATE opaque_link SET notify = FALSE, last_error = 'the link was unlinked before it was told', "
                     "  updated_at = CURRENT_TIMESTAMP WHERE peer_id = $1 AND notify",
                     pqxx::params{peerId})
                .affected_rows());
    });
}

std::vector<OpaqueLink> OpaqueLinks::expire() {
    return Transactions::exec("mirror::OpaqueLinks::expire", [&](pqxx::work& txn) {
        std::vector<OpaqueLink> out;
        const auto res = txn.exec(
            "UPDATE opaque_link SET state = 'expired', notify = TRUE, reason = 'offer_expired', "
            "  detail = 'nobody answered the offer before it expired', updated_at = CURRENT_TIMESTAMP, "
            "  finished_at = CURRENT_TIMESTAMP "
            "WHERE state IN ('offered', 'pending') AND expires_at <= CURRENT_TIMESTAMP RETURNING id");
        for (const auto row : res)
            out.push_back(*opaque_link_query::one(txn, "WHERE id = $1", pqxx::params{row[0].as<uint32_t>()}));
        return out;
    });
}

std::size_t OpaqueLinks::sweepFinished(const std::chrono::seconds age) {
    return Transactions::exec("mirror::OpaqueLinks::sweepFinished", [&](pqxx::work& txn) {
        return static_cast<std::size_t>(
            txn.exec("DELETE FROM opaque_link WHERE finished_at IS NOT NULL AND NOT notify "
                     "  AND NOT (side = 'host' AND state = 'ended') "
                     "  AND finished_at < CURRENT_TIMESTAMP - make_interval(secs => $1::bigint)",
                     pqxx::params{static_cast<int64_t>(age.count())})
                .affected_rows());
    });
}

std::vector<OpaqueLink> OpaqueLinks::hostRowsLocked(pqxx::transaction_base& txn, const uint32_t vaultId) {
    std::vector<OpaqueLink> out;
    for (const auto row : txn.exec(opaque_link_query::select("WHERE vault_id = $1 AND side = 'host' ORDER BY id FOR "
                                                             "UPDATE"),
                                   pqxx::params{vaultId}))
        out.push_back(opaque_link_query::linkFrom(row));
    return out;
}

std::vector<uint32_t> OpaqueLinks::settleRebound(pqxx::transaction_base& txn, const uint32_t vaultId) {
    std::vector<uint32_t> out;
    for (const auto row :
         txn.exec("UPDATE opaque_link SET state = 'removed', notify = FALSE, reason = 'rebound', "
                  "  detail = 'the kept copy was re-bound to the linked server that claimed it: it is that server''s "
                  "opaque copy now, under a new link', "
                  "  copy_outcome = 'kept', purge_copy = NULL, attempts = 0, last_error = NULL, "
                  "  updated_at = CURRENT_TIMESTAMP, finished_at = CURRENT_TIMESTAMP "
                  "WHERE vault_id = $1 AND side = 'host' AND state = 'ended' RETURNING id",
                  pqxx::params{vaultId}))
        out.push_back(row[0].as<uint32_t>());
    return out;
}

// ---- re-binds asked for on this server, the claimant (migration 194)

namespace opaque_rebind_query {

constexpr const char* kColumns = R"SQL(
    id, link_uid::text, peer_id, vault_id, vault_uid::text, copy, display_name, size_bytes, retention, head_generation,
    head_hash, incomplete_through, started_by, attempts, last_error
)SQL";

OpaqueRebind rowFrom(const pqxx::row_ref r) {
    OpaqueRebind o;
    o.id = r[0].as<uint32_t>();
    o.link_uid = r[1].as<std::string>();
    o.peer_id = r[2].as<uint32_t>();
    o.vault_id = opaque_link_query::opt<uint32_t>(r[3]);
    o.vault_uid = vh::crypto::id::fromUuid(r[4].as<std::string>());
    o.copy = r[5].as<uint32_t>();
    o.display_name = r[6].as<std::string>();
    o.size_bytes = r[7].as<uint64_t>();
    o.retention = r[8].as<uint32_t>();
    o.head_generation = r[9].as<uint64_t>();
    o.head_hash = r[10].as<std::string>();
    o.incomplete_through = opaque_link_query::opt<uint64_t>(r[11]);
    o.started_by = opaque_link_query::opt<uint32_t>(r[12]);
    o.attempts = r[13].as<uint32_t>();
    o.last_error = opaque_link_query::opt<std::string>(r[14]);
    return o;
}

}

void OpaqueRebinds::insert(pqxx::transaction_base& txn, const OpaqueRebind& r) {
    txn.exec("INSERT INTO opaque_rebind (link_uid, peer_id, vault_id, vault_uid, copy, display_name, size_bytes, "
             "  retention, head_generation, head_hash, incomplete_through, started_by) "
             "VALUES ($1::uuid, $2, $3, $4::uuid, $5, $6, $7, $8, $9, $10, $11, $12)",
             pqxx::params{r.link_uid, r.peer_id, r.vault_id, vh::crypto::id::toUuid(r.vault_uid), r.copy,
                          r.display_name, static_cast<int64_t>(r.size_bytes), r.retention,
                          static_cast<int64_t>(r.head_generation), r.head_hash,
                          r.incomplete_through ? std::optional<int64_t>(*r.incomplete_through) : std::nullopt,
                          r.started_by});
}

std::optional<OpaqueRebind> OpaqueRebinds::byUid(const std::string& linkUid) {
    return Transactions::exec("mirror::OpaqueRebinds::byUid", [&](pqxx::work& txn) -> std::optional<OpaqueRebind> {
        const auto r = txn.exec(std::string("SELECT ") + opaque_rebind_query::kColumns +
                                    " FROM opaque_rebind WHERE link_uid = $1::uuid",
                                pqxx::params{linkUid});
        if (r.empty()) return std::nullopt;
        return opaque_rebind_query::rowFrom(r[0]);
    });
}

std::vector<OpaqueRebind> OpaqueRebinds::all() {
    return Transactions::exec("mirror::OpaqueRebinds::all", [&](pqxx::work& txn) {
        std::vector<OpaqueRebind> out;
        for (const auto r : txn.exec(std::string("SELECT ") + opaque_rebind_query::kColumns +
                                     " FROM opaque_rebind ORDER BY id"))
            out.push_back(opaque_rebind_query::rowFrom(r));
        return out;
    });
}

bool OpaqueRebinds::pending(const vh::crypto::id::ObjectUid& vaultUid, const uint32_t peerId) {
    return Transactions::exec("mirror::OpaqueRebinds::pending", [&](pqxx::work& txn) {
        return !txn.exec("SELECT 1 FROM opaque_rebind WHERE vault_uid = $1::uuid AND peer_id = $2",
                         pqxx::params{vh::crypto::id::toUuid(vaultUid), peerId})
                    .empty();
    });
}

std::optional<OpaqueLink> OpaqueRebinds::complete(const uint32_t id, const std::string& ownNodeId,
                                                  const std::string& ownFingerprint,
                                                  const std::function<void(pqxx::transaction_base&)>& beforeCommit) {
    return Transactions::exec("mirror::OpaqueRebinds::complete", [&](pqxx::work& txn) -> std::optional<OpaqueLink> {
        const auto r = txn.exec(std::string("SELECT ") + opaque_rebind_query::kColumns +
                                    " FROM opaque_rebind WHERE id = $1 FOR UPDATE",
                                pqxx::params{id});
        if (r.empty()) return std::nullopt;
        const auto row = opaque_rebind_query::rowFrom(r[0]);
        OpaqueLink l;
        l.link_uid = row.link_uid;
        l.side = "core";
        l.peer_id = row.peer_id;
        l.vault_uid = row.vault_uid;
        l.vault_id = row.vault_id;
        l.display_name = row.display_name;
        l.size_bytes = row.size_bytes;
        l.retention = row.retention;
        l.owner_node_id = ownNodeId;
        l.owner_key_fingerprint = ownFingerprint;
        l.state = "linked";
        l.started_by = row.started_by;
        l.expires_at = std::time(nullptr);
        const auto link = OpaqueLinks::insert(txn, l);
        // The publish record starts from the head the claimant verified (its replay record), at the retention the
        // holder was told; not reconciled, so the first delivery reads the holder's listing and seeds what it holds.
        txn.exec("INSERT INTO opaque_link_publish (link_id, state, head_generation, head_hash, incomplete_through, "
                 "  retention_sent, reconciled) VALUES ($1, 'never', $2, $3, $4, $5, FALSE)",
                 pqxx::params{link.id, static_cast<int64_t>(row.head_generation), row.head_hash,
                              row.incomplete_through ? std::optional<int64_t>(*row.incomplete_through) : std::nullopt,
                              row.retention});
        txn.exec("DELETE FROM opaque_rebind WHERE id = $1", pqxx::params{id});
        if (beforeCommit) beforeCommit(txn);
        return link;
    });
}

std::optional<std::optional<uint32_t>> OpaqueRebinds::abandon(const uint32_t id) {
    return Transactions::exec("mirror::OpaqueRebinds::abandon", [&](pqxx::work& txn) -> std::optional<std::optional<uint32_t>> {
        const auto r = txn.exec("DELETE FROM opaque_rebind WHERE id = $1 RETURNING vault_id", pqxx::params{id});
        if (r.empty()) return std::nullopt;
        return opaque_link_query::opt<uint32_t>(r[0][0]);
    });
}

void OpaqueRebinds::noteAttempt(const uint32_t id, const std::string& error) {
    Transactions::exec("mirror::OpaqueRebinds::noteAttempt", [&](pqxx::work& txn) {
        txn.exec("UPDATE opaque_rebind SET attempts = attempts + 1, last_error = $2 WHERE id = $1",
                 pqxx::params{id, error.size() > 2000 ? error.substr(0, 2000) : error});
    });
}

std::vector<uint32_t> OpaqueLinks::settleClaimed(pqxx::transaction_base& txn, const uint32_t vaultId,
                                                 const std::string_view reason,
                                                 const std::optional<uint32_t> decidedBy) {
    std::vector<uint32_t> out;
    for (const auto row :
         txn.exec("UPDATE opaque_link SET state = 'removed', notify = FALSE, reason = $2, "
                  "  detail = 'the kept copy was claimed here: restored as a vault with its recovery material', "
                  "  decided_by = COALESCE($3, decided_by), copy_outcome = 'removed', purge_copy = NULL, "
                  "  attempts = 0, last_error = NULL, updated_at = CURRENT_TIMESTAMP, finished_at = CURRENT_TIMESTAMP "
                  "WHERE vault_id = $1 AND side = 'host' AND state = 'ended' RETURNING id",
                  pqxx::params{vaultId, std::string(reason), decidedBy}))
        out.push_back(row[0].as<uint32_t>());
    return out;
}

// ---- retention (#554, migration 196) --------------------------------------------------------------------------------

void OpaqueLinks::setRetainDays(const uint32_t id, const std::optional<uint32_t> days, const bool override) {
    Transactions::exec("mirror::OpaqueLinks::setRetainDays", [&](pqxx::work& txn) {
        if (txn.exec("UPDATE opaque_link SET retain_days = CASE WHEN side = 'host' OR $3::boolean THEN $2::integer END, "
                     "  retain_days_override = (side = 'core' AND $3::boolean), updated_at = CURRENT_TIMESTAMP "
                     "WHERE id = $1",
                     pqxx::params{id, days, override})
                .affected_rows() == 0)
            throw ops::NotFound("no opaque copy " + std::to_string(id));
    });
}

void OpaqueLinks::recordTold(const uint32_t id, const std::optional<uint32_t> told,
                             const std::optional<HolderReport>& report) {
    Transactions::exec("mirror::OpaqueLinks::recordTold", [&](pqxx::work& txn) {
        txn.exec("UPDATE opaque_link SET retain_days_told = $2 WHERE id = $1 AND side = 'core'",
                 pqxx::params{id, told});
    });
    if (report) recordReport(id, *report);
}

void OpaqueLinks::recordReport(const uint32_t id, const HolderReport& r) {
    Transactions::exec("mirror::OpaqueLinks::recordReport", [&](pqxx::work& txn) {
        std::optional<int64_t> discardAt;
        if (r.discard_at) discardAt = static_cast<int64_t>(*r.discard_at);
        txn.exec("UPDATE opaque_link SET holder_keep_removed = $2, holder_days = $3, holder_at_end = $4, "
                 "  holder_reported_at = CURRENT_TIMESTAMP, "
                 "  copy_discard_at = CASE WHEN state IN ('ending', 'ended') THEN to_timestamp($5::bigint) "
                 "                    ELSE copy_discard_at END "
                 "WHERE id = $1 AND side = 'core'",
                 pqxx::params{id, r.keep_removed, r.days, r.at_end, discardAt});
    });
}

std::vector<OpaqueLink> OpaqueLinks::linkedAsCore() {
    return Transactions::exec("mirror::OpaqueLinks::linkedAsCore", [&](pqxx::work& txn) {
        return opaque_link_query::many(txn,
                                       "WHERE side = 'core' AND state = 'linked' AND peer_id IN "
                                       "(SELECT id FROM peer WHERE revoked_at IS NULL) ORDER BY id",
                                       pqxx::params{});
    });
}

}
