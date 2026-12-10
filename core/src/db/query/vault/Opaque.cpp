#include "db/query/vault/Opaque.hpp"

#include "db/Transactions.hpp"
#include "db/encoding/bytea.hpp"

#include <pqxx/pqxx>

#include <algorithm>
#include <string>

namespace vh::db::query::vault {

namespace opaque_query_detail {

using vh::crypto::id::fromUuid;
using vh::crypto::id::toUuid;

// A PostgreSQL array literal of uuids ("{a,b}"): their text form is hex and hyphens only.
std::string uuidArray(const std::vector<Opaque::ObjectId>& ids) {
    std::string out = "{";
    for (std::size_t i = 0; i < ids.size(); ++i) {
        if (i) out += ',';
        out += toUuid(ids[i]);
    }
    out += '}';
    return out;
}

constexpr const char* kRecordColumns =
    "v.id, v.uid::text AS uid, v.name, trim(v.mount_point) AS alias, o.owner_node_id, o.owner_key_fingerprint, "
    "o.head_generation, o.retention_owner, EXTRACT(EPOCH FROM o.created_at)::BIGINT AS created, "
    "EXTRACT(EPOCH FROM o.closed_at)::BIGINT AS closed ";

Opaque::Record recordFrom(const pqxx::row_ref row) {
    Opaque::Record r;
    r.vault_id = row["id"].as<uint32_t>();
    r.vault_uid = fromUuid(row["uid"].as<std::string>());
    r.display_name = row["name"].as<std::string>();
    r.backing_alias = row["alias"].as<std::string>();
    r.owner = {.node_id = row["owner_node_id"].as<std::string>(),
               .key_fingerprint = row["owner_key_fingerprint"].as<std::string>()};
    if (!row["head_generation"].is_null()) r.head = row["head_generation"].as<uint64_t>();
    r.retention = {.owner = row["retention_owner"].as<uint32_t>()};
    r.created_at = static_cast<std::time_t>(row["created"].as<int64_t>());
    if (!row["closed"].is_null()) r.closed_at = static_cast<std::time_t>(row["closed"].as<int64_t>());
    return r;
}

constexpr const char* kObjectColumns =
    "object_id::text AS object_id, seq, size_bytes, ciphertext_hash, generation, "
    "EXTRACT(EPOCH FROM stored_at)::BIGINT AS stored ";

Opaque::Object objectFrom(const pqxx::row_ref row) {
    Opaque::Object o;
    o.id = fromUuid(row["object_id"].as<std::string>());
    o.seq = row["seq"].as<uint64_t>();
    o.size = row["size_bytes"].as<uint64_t>();
    o.hash = row["ciphertext_hash"].as<std::string>();
    if (!row["generation"].is_null()) o.generation = row["generation"].as<uint64_t>();
    o.stored_at = static_cast<std::time_t>(row["stored"].as<int64_t>());
    return o;
}

constexpr const char* kGenerationColumns =
    "generation, parent_hash, ciphertext_hash, size_bytes, EXTRACT(EPOCH FROM received_at)::BIGINT AS received ";

Opaque::Generation generationFrom(const pqxx::row_ref row) {
    Opaque::Generation g;
    g.generation = row["generation"].as<uint64_t>();
    if (!row["parent_hash"].is_null()) g.parent_hash = row["parent_hash"].as<std::string>();
    g.hash = row["ciphertext_hash"].as<std::string>();
    g.size = row["size_bytes"].as<uint64_t>();
    g.received_at = static_cast<std::time_t>(row["received"].as<int64_t>());
    return g;
}

// Deletes the rows of the vault's generations older than the newest `keep` (the caller holds the row lock); returns
// their numbers, oldest first.
std::vector<uint64_t> pruneGenerations(pqxx::work& txn, const uint32_t vaultId, const uint32_t keep) {
    std::vector<uint64_t> out;
    for (const auto& row : txn.exec("DELETE FROM opaque_manifest_generation WHERE vault_id = $1 AND generation NOT IN "
                                    "(SELECT generation FROM opaque_manifest_generation WHERE vault_id = $1 "
                                    " ORDER BY generation DESC LIMIT $2) RETURNING generation",
                                    pqxx::params{vaultId, static_cast<int64_t>(keep)}))
        out.push_back(row[0].as<uint64_t>());
    std::ranges::sort(out);
    return out;
}

}

std::optional<uint32_t> Opaque::create(const std::string& displayName, const ObjectId& vaultUid,
                                       const std::string& backingAlias, const KeyOwner& owner,
                                       const uint32_t ownerRetention) {
    return Transactions::exec("Opaque::create", [&](pqxx::work& txn) -> std::optional<uint32_t> {
        // A deleted vault pending purge keeps its uid too.
        if (!txn.exec("SELECT 1 FROM vault WHERE uid = $1::uuid", pqxx::params{vh::crypto::id::toUuid(vaultUid)})
                 .empty())
            return std::nullopt;
        const auto id = txn.exec("INSERT INTO vault (name, type, description, owner_id, mount_point, quota, is_active, "
                                 "uid) VALUES ($1, 'opaque', '', NULL, $2, 0, TRUE, $3::uuid) RETURNING id",
                                 pqxx::params{displayName, backingAlias, vh::crypto::id::toUuid(vaultUid)})
                            .one_field()
                            .as<uint32_t>();
        txn.exec("INSERT INTO opaque_vault (vault_id, owner_node_id, owner_key_fingerprint, retention_owner) "
                 "VALUES ($1, $2, $3, $4)",
                 pqxx::params{id, owner.node_id, owner.key_fingerprint, static_cast<int64_t>(ownerRetention)});
        txn.commit();
        return id;
    });
}

std::optional<Opaque::Record> Opaque::get(const uint32_t vaultId) {
    return Transactions::exec("Opaque::get", [&](pqxx::work& txn) -> std::optional<Record> {
        const auto res = txn.exec(std::string("SELECT ") + opaque_query_detail::kRecordColumns +
                                      "FROM opaque_vault o JOIN vault v ON v.id = o.vault_id "
                                      "WHERE o.vault_id = $1 AND v.deleted_at IS NULL",
                                  pqxx::params{vaultId});
        if (res.empty()) return std::nullopt;
        return opaque_query_detail::recordFrom(res.one_row_ref());
    });
}

std::optional<uint32_t> Opaque::idByUid(const ObjectId& vaultUid) {
    return Transactions::exec("Opaque::idByUid", [&](pqxx::work& txn) -> std::optional<uint32_t> {
        const auto res = txn.exec("SELECT o.vault_id FROM opaque_vault o JOIN vault v ON v.id = o.vault_id "
                                  "WHERE v.uid = $1::uuid AND v.type = 'opaque' AND v.deleted_at IS NULL",
                                  pqxx::params{vh::crypto::id::toUuid(vaultUid)});
        if (res.empty()) return std::nullopt;
        return res.one_field().as<uint32_t>();
    });
}

std::vector<Opaque::Record> Opaque::list() {
    return Transactions::exec("Opaque::list", [&](pqxx::work& txn) {
        std::vector<Record> out;
        for (const auto& row : txn.exec(std::string("SELECT ") + opaque_query_detail::kRecordColumns +
                                        "FROM opaque_vault o JOIN vault v ON v.id = o.vault_id "
                                        "WHERE v.deleted_at IS NULL ORDER BY v.id"))
            out.push_back(opaque_query_detail::recordFrom(row));
        return out;
    });
}

std::optional<Opaque::Object> Opaque::object(const uint32_t vaultId, const ObjectId& id) {
    return Transactions::exec("Opaque::object", [&](pqxx::work& txn) -> std::optional<Object> {
        const auto res = txn.exec(std::string("SELECT ") + opaque_query_detail::kObjectColumns +
                                      "FROM opaque_object WHERE vault_id = $1 AND object_id = $2::uuid",
                                  pqxx::params{vaultId, vh::crypto::id::toUuid(id)});
        if (res.empty()) return std::nullopt;
        return opaque_query_detail::objectFrom(res.one_row_ref());
    });
}

std::vector<Opaque::Object> Opaque::objects(const uint32_t vaultId) {
    return Transactions::exec("Opaque::objects", [&](pqxx::work& txn) {
        std::vector<Object> out;
        for (const auto& row : txn.exec(std::string("SELECT ") + opaque_query_detail::kObjectColumns +
                                            "FROM opaque_object WHERE vault_id = $1 ORDER BY seq, object_id",
                                        pqxx::params{vaultId}))
            out.push_back(opaque_query_detail::objectFrom(row));
        return out;
    });
}

std::vector<Opaque::Object> Opaque::objectsPage(const uint32_t vaultId, const std::optional<After>& after,
                                                const uint32_t limit) {
    return Transactions::exec("Opaque::objectsPage", [&](pqxx::work& txn) {
        std::vector<Object> out;
        const auto columns = std::string("SELECT ") + opaque_query_detail::kObjectColumns + "FROM opaque_object ";
        const auto res =
            after ? txn.exec(columns + "WHERE vault_id = $1 AND (seq, object_id) > ($2, $3::uuid) "
                                       "ORDER BY seq, object_id LIMIT $4",
                             pqxx::params{vaultId, static_cast<int64_t>(after->seq),
                                          vh::crypto::id::toUuid(after->id), static_cast<int64_t>(limit)})
                  : txn.exec(columns + "WHERE vault_id = $1 ORDER BY seq, object_id LIMIT $2",
                             pqxx::params{vaultId, static_cast<int64_t>(limit)});
        for (const auto& row : res) out.push_back(opaque_query_detail::objectFrom(row));
        return out;
    });
}

bool Opaque::insertObject(const uint32_t vaultId, const Object& object) {
    return Transactions::exec("Opaque::insertObject", [&](pqxx::work& txn) {
        const auto res = txn.exec("INSERT INTO opaque_object (vault_id, object_id, seq, size_bytes, ciphertext_hash) "
                                  "VALUES ($1, $2::uuid, $3, $4, $5) ON CONFLICT (vault_id, object_id) DO NOTHING",
                                  pqxx::params{vaultId, vh::crypto::id::toUuid(object.id),
                                               static_cast<int64_t>(object.seq), static_cast<int64_t>(object.size),
                                               object.hash});
        txn.commit();
        return res.affected_rows() == 1;
    });
}

std::vector<Opaque::Generation> Opaque::generations(const uint32_t vaultId) {
    return Transactions::exec("Opaque::generations", [&](pqxx::work& txn) {
        std::vector<Generation> out;
        for (const auto& row : txn.exec(std::string("SELECT ") + opaque_query_detail::kGenerationColumns +
                                            "FROM opaque_manifest_generation WHERE vault_id = $1 ORDER BY generation",
                                        pqxx::params{vaultId}))
            out.push_back(opaque_query_detail::generationFrom(row));
        return out;
    });
}

std::optional<Opaque::Generation> Opaque::generation(const uint32_t vaultId, const uint64_t number) {
    return Transactions::exec("Opaque::generation", [&](pqxx::work& txn) -> std::optional<Generation> {
        const auto res = txn.exec(std::string("SELECT ") + opaque_query_detail::kGenerationColumns +
                                      "FROM opaque_manifest_generation WHERE vault_id = $1 AND generation = $2",
                                  pqxx::params{vaultId, static_cast<int64_t>(number)});
        if (res.empty()) return std::nullopt;
        return opaque_query_detail::generationFrom(res.one_row_ref());
    });
}

Opaque::CommitOutcome Opaque::commit(const uint32_t vaultId, const std::optional<uint64_t> expectedHead,
                                     const Generation& generation, const std::vector<ObjectId>& introduced,
                                     const uint32_t ceiling) {
    return Transactions::exec("Opaque::commit", [&](pqxx::work& txn) -> CommitOutcome {
        const auto locked = txn.exec("SELECT head_generation, retention_owner FROM opaque_vault WHERE vault_id = $1 "
                                     "FOR UPDATE",
                                     pqxx::params{vaultId});
        if (locked.empty()) return {.result = CommitResult::NoVault};
        const auto head = locked[0][0].is_null() ? std::nullopt : std::optional<uint64_t>(locked[0][0].as<uint64_t>());
        if (head != expectedHead) return {.result = CommitResult::HeadMoved};
        const auto effective = std::min(locked[0][1].as<uint32_t>(), ceiling);
        // Every object it introduces is still staged (checked before anything is written: returning commits).
        const auto ids = opaque_query_detail::uuidArray(introduced);
        if (!introduced.empty() &&
            txn.exec("SELECT count(*) FROM opaque_object "
                     "WHERE vault_id = $1 AND generation IS NULL AND object_id = ANY($2::uuid[])",
                     pqxx::params{vaultId, ids})
                    .one_field()
                    .as<uint64_t>() != introduced.size())
            return {.result = CommitResult::ObjectsNotStaged};

        txn.exec("INSERT INTO opaque_manifest_generation (vault_id, generation, parent_hash, ciphertext_hash, "
                 "size_bytes) VALUES ($1, $2, $3, $4, $5)",
                 pqxx::params{vaultId, static_cast<int64_t>(generation.generation), generation.parent_hash,
                              generation.hash, static_cast<int64_t>(generation.size)});
        if (!introduced.empty())
            txn.exec("UPDATE opaque_object SET generation = $2 "
                     "WHERE vault_id = $1 AND generation IS NULL AND object_id = ANY($3::uuid[])",
                     pqxx::params{vaultId, static_cast<int64_t>(generation.generation), ids});
        txn.exec("UPDATE opaque_vault SET head_generation = $2 WHERE vault_id = $1",
                 pqxx::params{vaultId, static_cast<int64_t>(generation.generation)});
        CommitOutcome out{.result = CommitResult::Committed,
                          .pruned = opaque_query_detail::pruneGenerations(txn, vaultId, effective)};
        txn.commit();
        return out;
    });
}

std::optional<Opaque::RetentionOutcome> Opaque::setRetention(const uint32_t vaultId, const uint32_t owner,
                                                             const uint32_t ceiling) {
    return Transactions::exec("Opaque::setRetention", [&](pqxx::work& txn) -> std::optional<RetentionOutcome> {
        if (txn.exec("SELECT 1 FROM opaque_vault WHERE vault_id = $1 FOR UPDATE", pqxx::params{vaultId}).empty())
            return std::nullopt;
        const auto effective = std::min(owner, ceiling);
        txn.exec("UPDATE opaque_vault SET retention_owner = $2 WHERE vault_id = $1",
                 pqxx::params{vaultId, static_cast<int64_t>(owner)});
        RetentionOutcome out{.retention = {.owner = owner, .effective = effective},
                             .pruned = opaque_query_detail::pruneGenerations(txn, vaultId, effective)};
        txn.commit();
        return out;
    });
}

std::vector<Opaque::ObjectId> Opaque::deleteObjects(const uint32_t vaultId, const std::vector<ObjectId>& ids) {
    if (ids.empty()) return {};
    return Transactions::exec("Opaque::deleteObjects", [&](pqxx::work& txn) {
        std::vector<ObjectId> out;
        // The vault's row lock: a commit marking these objects waits, or sees them gone.
        txn.exec("SELECT 1 FROM opaque_vault WHERE vault_id = $1 FOR UPDATE", pqxx::params{vaultId});
        for (const auto& row : txn.exec("DELETE FROM opaque_object WHERE vault_id = $1 AND object_id = ANY($2::uuid[]) "
                                        "RETURNING object_id::text",
                                        pqxx::params{vaultId, opaque_query_detail::uuidArray(ids)}))
            out.push_back(vh::crypto::id::fromUuid(row[0].as<std::string>()));
        txn.commit();
        return out;
    });
}

Opaque::Usage Opaque::usage(const uint32_t vaultId) {
    return Transactions::exec("Opaque::usage", [&](pqxx::work& txn) {
        const auto row = txn.exec("SELECT "
                                  "(SELECT COALESCE(SUM(size_bytes), 0) FROM opaque_object WHERE vault_id = $1), "
                                  "(SELECT COUNT(*) FROM opaque_object WHERE vault_id = $1), "
                                  "(SELECT COUNT(*) FROM opaque_object WHERE vault_id = $1 AND generation IS NULL), "
                                  "(SELECT COALESCE(SUM(size_bytes), 0) FROM opaque_manifest_generation "
                                  " WHERE vault_id = $1)",
                                  pqxx::params{vaultId})
                             .one_row();
        return Usage{.object_bytes = row[0].as<uint64_t>(), .object_count = row[1].as<uint64_t>(),
                     .staged_count = row[2].as<uint64_t>(), .manifest_bytes = row[3].as<uint64_t>()};
    });
}

Opaque::Totals Opaque::totals() {
    return Transactions::exec("Opaque::totals", [](pqxx::work& txn) {
        const auto row = txn.exec("SELECT (SELECT COUNT(*) FROM opaque_vault), "
                                  "(SELECT COALESCE(SUM(size_bytes), 0) FROM opaque_object), "
                                  "(SELECT COALESCE(SUM(size_bytes), 0) FROM opaque_manifest_generation)")
                             .one_row();
        return Totals{.vault_count = row[0].as<uint64_t>(), .object_bytes = row[1].as<uint64_t>(),
                      .manifest_bytes = row[2].as<uint64_t>()};
    });
}

bool Opaque::close(const uint32_t vaultId) {
    return Transactions::exec("Opaque::close", [&](pqxx::work& txn) {
        return txn.exec("UPDATE opaque_vault SET closed_at = CURRENT_TIMESTAMP WHERE vault_id = $1 AND closed_at IS NULL",
                        pqxx::params{vaultId})
                   .affected_rows() > 0;
    });
}

bool Opaque::setClaimVerifier(const uint32_t vaultId, const std::string& verifier, const std::string& holderFingerprint,
                              const std::vector<std::vector<uint8_t>>& envelopes) {
    return Transactions::exec("Opaque::setClaimVerifier", [&](pqxx::work& txn) {
        const auto set = txn.exec("UPDATE opaque_vault SET claim_verifier = $2, claim_holder_fingerprint = $3, "
                                  "  claim_verifier_at = CURRENT_TIMESTAMP "
                                  "WHERE vault_id = $1 AND closed_at IS NULL",
                                  pqxx::params{vaultId, verifier, holderFingerprint})
                             .affected_rows() > 0;
        if (!set) return false;
        // The envelopes go with the verifier they were sent with: replaced as a whole, never kept from an older one.
        txn.exec("DELETE FROM opaque_claim_envelope WHERE vault_id = $1", pqxx::params{vaultId});
        for (std::size_t i = 0; i < envelopes.size(); ++i)
            txn.exec("INSERT INTO opaque_claim_envelope (vault_id, position, envelope) VALUES ($1, $2, $3::bytea)",
                     pqxx::params{vaultId, static_cast<int>(i), encoding::to_hex_bytea(envelopes[i])});
        return true;
    });
}

bool Opaque::clearClaimVerifier(const uint32_t vaultId) {
    return Transactions::exec("Opaque::clearClaimVerifier", [&](pqxx::work& txn) {
        const auto set = txn.exec("UPDATE opaque_vault SET claim_verifier = NULL, claim_holder_fingerprint = NULL, "
                                  "  claim_verifier_at = NULL WHERE vault_id = $1 AND closed_at IS NULL",
                                  pqxx::params{vaultId})
                             .affected_rows() > 0;
        if (set) txn.exec("DELETE FROM opaque_claim_envelope WHERE vault_id = $1", pqxx::params{vaultId});
        return set;
    });
}

std::vector<std::vector<uint8_t>> Opaque::claimEnvelopes(const uint32_t vaultId) {
    return Transactions::exec("Opaque::claimEnvelopes", [&](pqxx::work& txn) {
        std::vector<std::vector<uint8_t>> out;
        for (const auto r : txn.exec("SELECT envelope FROM opaque_claim_envelope WHERE vault_id = $1 ORDER BY position",
                                     pqxx::params{vaultId}))
            out.push_back(encoding::from_hex_bytea(r[0].as<std::string>()));
        return out;
    });
}

std::size_t Opaque::claimEnvelopeCount(const uint32_t vaultId) {
    return Transactions::exec("Opaque::claimEnvelopeCount", [&](pqxx::work& txn) {
        return txn.exec("SELECT count(*) FROM opaque_claim_envelope WHERE vault_id = $1", pqxx::params{vaultId})
            .one_field_ref()
            .as<std::size_t>();
    });
}

std::optional<std::string> Opaque::claimVerifier(const uint32_t vaultId) {
    return Transactions::exec("Opaque::claimVerifier", [&](pqxx::work& txn) -> std::optional<std::string> {
        const auto r = txn.exec("SELECT claim_verifier FROM opaque_vault WHERE vault_id = $1", pqxx::params{vaultId});
        if (r.empty() || r[0][0].is_null()) return std::nullopt;
        return r[0][0].as<std::string>();
    });
}

std::optional<std::string> Opaque::claimHolderFingerprint(const uint32_t vaultId) {
    return Transactions::exec("Opaque::claimHolderFingerprint", [&](pqxx::work& txn) -> std::optional<std::string> {
        const auto r =
            txn.exec("SELECT claim_holder_fingerprint FROM opaque_vault WHERE vault_id = $1", pqxx::params{vaultId});
        if (r.empty() || r[0][0].is_null()) return std::nullopt;
        return r[0][0].as<std::string>();
    });
}

std::optional<Opaque::Removed> Opaque::remove(const uint32_t vaultId) {
    return Transactions::exec("Opaque::remove",
                              [&](pqxx::work& txn) -> std::optional<Removed> { return remove(txn, vaultId); });
}

std::optional<Opaque::Removed> Opaque::remove(pqxx::transaction_base& txn, const uint32_t vaultId) {
    // Under the vault's row lock, as a commit takes it: a publish step in another process waits, then finds no vault.
    if (txn.exec("SELECT 1 FROM opaque_vault WHERE vault_id = $1 FOR UPDATE", pqxx::params{vaultId}).empty())
        return std::nullopt;
    Removed out;
    const auto o = txn.exec("SELECT count(*), COALESCE(sum(size_bytes), 0) FROM opaque_object WHERE vault_id = $1",
                            pqxx::params{vaultId});
    out.objects = o[0][0].as<uint64_t>();
    out.object_bytes = o[0][1].as<uint64_t>();
    const auto g = txn.exec("SELECT count(*), COALESCE(sum(size_bytes), 0) FROM opaque_manifest_generation "
                            "WHERE vault_id = $1",
                            pqxx::params{vaultId});
    out.generations = g[0][0].as<uint64_t>();
    out.manifest_bytes = g[0][1].as<uint64_t>();
    // Cascades to opaque_vault, its generations and objects; an opaque link row keeps its vault_id as NULL.
    txn.exec("DELETE FROM vault WHERE id = $1 AND type = 'opaque'", pqxx::params{vaultId});
    return out;
}

bool Opaque::rebind(pqxx::transaction_base& txn, const uint32_t vaultId, const std::string& ownerNodeId,
                    const std::string& fingerprint, const uint32_t retention) {
    return txn.exec("UPDATE opaque_vault SET owner_node_id = $2, owner_key_fingerprint = $3, retention_owner = $4, "
                    "  closed_at = NULL WHERE vault_id = $1 AND closed_at IS NOT NULL",
                    pqxx::params{vaultId, ownerNodeId, fingerprint, retention})
               .affected_rows() > 0;
}

std::optional<bool> Opaque::lockClosed(pqxx::transaction_base& txn, const uint32_t vaultId) {
    const auto res = txn.exec("SELECT closed_at IS NOT NULL FROM opaque_vault WHERE vault_id = $1 FOR UPDATE",
                              pqxx::params{vaultId});
    if (res.empty()) return std::nullopt;
    return res[0][0].as<bool>();
}

}
