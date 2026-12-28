#include "db/query/mirror/OpaqueChain.hpp"

#include "db/Transactions.hpp"
#include "db/encoding/bytea.hpp"

#include <vl/vaultfmt/manifest/Objects.hpp>

#include <fmt/format.h>
#include <paths.h>
#include <pqxx/pqxx>
#include <sodium.h>

#include <stdexcept>

namespace vh::db::query::mirror {

namespace opaque_chain_query {

using vh::crypto::id::fromUuid;
using vh::crypto::id::toUuid;

std::string blakeHex(const std::vector<uint8_t>& bytes) {
    std::array<unsigned char, crypto_generichash_BYTES> out{};
    crypto_generichash(out.data(), out.size(), bytes.data(), bytes.size(), nullptr, 0);
    std::string hex;
    hex.reserve(out.size() * 2);
    for (const auto b : out) hex += fmt::format("{:02x}", b);
    return hex;
}

ChainObjectKind kindOf(const std::string& s) {
    if (s == "segment") return ChainObjectKind::Segment;
    if (s == "envelope") return ChainObjectKind::Envelope;
    return ChainObjectKind::Content;
}

template <class T>
std::optional<T> opt(const pqxx::field_ref f) {
    if (f.is_null()) return std::nullopt;
    return f.as<T>();
}

std::optional<std::time_t> optTime(const pqxx::field_ref f) {
    if (f.is_null()) return std::nullopt;
    return static_cast<std::time_t>(f.as<int64_t>());
}

// A link's publish record is written only while the link is linked (#554 slice G1): the row taken FOR SHARE, so a
// delivery under way when the link ends waits for the ending's transaction (which deletes the record) and then finds
// it not linked, writing nothing; and an ending waits for a write already under way, then deletes what it wrote.
bool linkedForWrite(pqxx::work& txn, const uint32_t linkId) {
    return !txn.exec("SELECT 1 FROM opaque_link WHERE id = $1 AND side = 'core' AND state = 'linked' FOR SHARE",
                     pqxx::params{linkId})
                .empty();
}

// A uuid[] literal for an array parameter.
std::string uuidArray(const std::vector<ObjectId>& ids) {
    std::string out = "{";
    for (std::size_t i = 0; i < ids.size(); ++i) {
        if (i) out += ',';
        out += toUuid(ids[i]);
    }
    return out + "}";
}

constexpr const char* kObjectColumns =
    "c.object_id::text, c.kind, c.size_bytes, c.hash, c.generation, c.file_uid::text, c.first_generation, "
    "c.last_generation";

ChainObject objectFrom(const pqxx::row_ref r) {
    ChainObject o;
    o.id = fromUuid(r[0].as<std::string>());
    o.kind = kindOf(r[1].as<std::string>());
    o.size = r[2].as<uint64_t>();
    o.hash = opt<std::string>(r[3]);
    o.generation = opt<std::string>(r[4]);
    if (!r[5].is_null()) o.file_uid = fromUuid(r[5].as<std::string>());
    o.first_generation = opt<uint64_t>(r[6]);
    o.last_generation = opt<uint64_t>(r[7]);
    return o;
}

}

std::string to_string(const ChainObjectKind kind) {
    switch (kind) {
        case ChainObjectKind::Segment: return "segment";
        case ChainObjectKind::Envelope: return "envelope";
        default: return "content";
    }
}

std::optional<uint64_t> OpaqueChain::head(const uint32_t vaultId) {
    return Transactions::exec("OpaqueChain::head", [&](pqxx::work& txn) -> std::optional<uint64_t> {
        const auto r = txn.exec("SELECT head_generation FROM opaque_chain WHERE vault_id = $1", pqxx::params{vaultId});
        if (r.empty() || r[0][0].is_null()) return std::nullopt;
        return r[0][0].as<uint64_t>();
    });
}

bool OpaqueChain::bucketOnlyFiles(const uint32_t vaultId) {
    return Transactions::exec("OpaqueChain::bucketOnlyFiles", [&](pqxx::work& txn) {
        return !txn.exec("SELECT 1 FROM vault v JOIN sync s ON s.vault_id = v.id JOIN rsync r ON r.sync_id = s.id "
                         "WHERE v.id = $1 AND v.type = 's3' AND (r.strategy = 'cache' OR (r.strategy = 'hybrid' "
                         "AND EXISTS (SELECT 1 FROM local_pin p JOIN fs_entry e ON e.id = p.entry_id "
                         "WHERE e.vault_id = v.id AND p.cloud)))",
                         pqxx::params{vaultId}).empty();
    });
}

std::optional<ChainGeneration> OpaqueChain::generation(const uint32_t vaultId, const uint64_t generation,
                                                       const bool withBytes) {
    using namespace opaque_chain_query;
    return Transactions::exec("OpaqueChain::generation", [&](pqxx::work& txn) -> std::optional<ChainGeneration> {
        const auto r = txn.exec(fmt::format("SELECT generation, root_sha256, hash, parent_hash, size_bytes, "
                                            "EXTRACT(EPOCH FROM published_at)::bigint, {} FROM opaque_chain_generation "
                                            "WHERE vault_id = $1 AND generation = $2",
                                            withBytes ? "bytes" : "NULL::bytea"),
                                pqxx::params{vaultId, static_cast<int64_t>(generation)});
        if (r.empty()) return std::nullopt;
        ChainGeneration g;
        g.generation = r[0][0].as<uint64_t>();
        g.root_sha256 = r[0][1].as<std::string>();
        g.hash = r[0][2].as<std::string>();
        g.parent_hash = opt<std::string>(r[0][3]);
        g.size = r[0][4].as<uint64_t>();
        g.published_at = r[0][5].as<std::time_t>();
        if (withBytes) g.bytes = encoding::from_hex_bytea(r[0][6].as<std::string>());
        return g;
    });
}

std::optional<ChainGeneration> OpaqueChain::commitRoot(const uint32_t vaultId,
                                                       const std::optional<uint64_t>& expectedHead,
                                                       const std::vector<uint8_t>& bytes) {
    using namespace opaque_chain_query;
    if (bytes.empty()) throw std::invalid_argument("an opaque chain root is never empty");
    return Transactions::exec("OpaqueChain::commitRoot", [&](pqxx::work& txn) -> std::optional<ChainGeneration> {
        txn.exec("INSERT INTO opaque_chain (vault_id) VALUES ($1) ON CONFLICT (vault_id) DO NOTHING",
                 pqxx::params{vaultId});
        const auto row = txn.exec("SELECT head_generation FROM opaque_chain WHERE vault_id = $1 FOR UPDATE",
                                  pqxx::params{vaultId});
        const auto head = opt<uint64_t>(row[0][0]);
        if (head != expectedHead) return std::nullopt;
        ChainGeneration g;
        g.generation = head.value_or(0) + 1;
        g.root_sha256 = vl::vaultfmt::manifest::sha256Hex(bytes);
        g.hash = blakeHex(bytes);
        g.size = bytes.size();
        if (head) {
            const auto parent = txn.exec("SELECT hash FROM opaque_chain_generation WHERE vault_id = $1 AND "
                                         "generation = $2",
                                         pqxx::params{vaultId, static_cast<int64_t>(*head)});
            if (!parent.empty()) g.parent_hash = parent[0][0].as<std::string>();
        }
        g.published_at = txn.exec("INSERT INTO opaque_chain_generation (vault_id, generation, root_sha256, hash, "
                                  "  parent_hash, size_bytes, bytes) VALUES ($1, $2, $3, $4, $5, $6, $7::bytea) "
                                  "RETURNING EXTRACT(EPOCH FROM published_at)::bigint",
                                  pqxx::params{vaultId, static_cast<int64_t>(g.generation), g.root_sha256, g.hash,
                                               g.parent_hash, static_cast<int64_t>(g.size),
                                               encoding::to_hex_bytea(bytes)})
                             .one_field_ref()
                             .as<std::time_t>();
        txn.exec("UPDATE opaque_chain SET head_generation = $2, updated_at = CURRENT_TIMESTAMP WHERE vault_id = $1",
                 pqxx::params{vaultId, static_cast<int64_t>(g.generation)});
        g.bytes = bytes;
        return g;
    });
}

void OpaqueChain::stageSegment(const uint32_t vaultId, const ObjectId& sid, const std::vector<uint8_t>& bytes) {
    using namespace opaque_chain_query;
    Transactions::exec("OpaqueChain::stageSegment", [&](pqxx::work& txn) {
        const auto r = txn.exec("INSERT INTO opaque_chain_object (vault_id, object_id, kind, size_bytes, hash, bytes) "
                                "VALUES ($1, $2::uuid, 'segment', $3, $4, $5::bytea) "
                                "ON CONFLICT (vault_id, object_id) DO NOTHING RETURNING 1",
                                pqxx::params{vaultId, toUuid(sid), static_cast<int64_t>(bytes.size()), blakeHex(bytes),
                                             encoding::to_hex_bytea(bytes)});
        // A fresh random sid: an existing one means the store was asked to write it twice.
        if (r.empty()) throw std::runtime_error("opaque chain: the segment is already held");
    });
}

std::optional<std::vector<uint8_t>> OpaqueChain::objectBytes(const uint32_t vaultId, const ObjectId& id) {
    using namespace opaque_chain_query;
    return Transactions::exec("OpaqueChain::objectBytes", [&](pqxx::work& txn) -> std::optional<std::vector<uint8_t>> {
        const auto r = txn.exec("SELECT bytes FROM opaque_chain_object WHERE vault_id = $1 AND object_id = $2::uuid "
                                "AND bytes IS NOT NULL",
                                pqxx::params{vaultId, toUuid(id)});
        if (r.empty()) return std::nullopt;
        return encoding::from_hex_bytea(r[0][0].as<std::string>());
    });
}

std::vector<ObjectId> OpaqueChain::segments(const uint32_t vaultId) {
    using namespace opaque_chain_query;
    return Transactions::exec("OpaqueChain::segments", [&](pqxx::work& txn) {
        std::vector<ObjectId> out;
        for (const auto r : txn.exec("SELECT object_id::text FROM opaque_chain_object WHERE vault_id = $1 AND "
                                     "kind = 'segment' ORDER BY object_id",
                                     pqxx::params{vaultId}))
            out.push_back(fromUuid(r[0].as<std::string>()));
        return out;
    });
}

void OpaqueChain::removeObject(const uint32_t vaultId, const ObjectId& id) {
    using namespace opaque_chain_query;
    Transactions::exec("OpaqueChain::removeObject", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM opaque_chain_object WHERE vault_id = $1 AND object_id = $2::uuid",
                 pqxx::params{vaultId, toUuid(id)});
    });
}

void OpaqueChain::recordNamed(const uint32_t vaultId, const uint64_t generation, const std::vector<NamedObject>& named) {
    using namespace opaque_chain_query;
    Transactions::exec("OpaqueChain::recordNamed", [&](pqxx::work& txn) {
        const auto g = static_cast<int64_t>(generation);
        std::vector<ObjectId> ids;
        ids.reserve(named.size());
        for (const auto& n : named) {
            ids.push_back(n.id);
            const auto file = n.file_uid ? std::optional<std::string>(toUuid(*n.file_uid)) : std::nullopt;
            txn.exec("INSERT INTO opaque_chain_object (vault_id, object_id, kind, size_bytes, generation, file_uid, "
                     "  first_generation) VALUES ($1, $2::uuid, $3, $4, $5, $6::uuid, $7) "
                     "ON CONFLICT (vault_id, object_id) DO UPDATE SET last_generation = NULL, "
                     "  first_generation = COALESCE(opaque_chain_object.first_generation, EXCLUDED.first_generation)",
                     pqxx::params{vaultId, toUuid(n.id), to_string(n.kind), static_cast<int64_t>(n.size), n.generation,
                                  file, g});
        }
        const auto array = uuidArray(ids);
        txn.exec("UPDATE opaque_chain_object SET last_generation = $2 - 1 WHERE vault_id = $1 AND last_generation IS NULL "
                 "AND first_generation IS NOT NULL AND object_id <> ALL ($3::uuid[])",
                 pqxx::params{vaultId, g, array});
        txn.exec("DELETE FROM opaque_chain_object WHERE vault_id = $1 AND first_generation IS NULL",
                 pqxx::params{vaultId});
    });
}

std::vector<ChainObject> OpaqueChain::missingFor(const uint32_t vaultId, const uint64_t generation,
                                                 const uint32_t linkId) {
    using namespace opaque_chain_query;
    return Transactions::exec("OpaqueChain::missingFor", [&](pqxx::work& txn) {
        std::vector<ChainObject> out;
        for (const auto r : txn.exec(
                 fmt::format("SELECT {} FROM opaque_chain_object c WHERE c.vault_id = $1 AND c.first_generation <= $2 "
                             "AND (c.last_generation IS NULL OR c.last_generation >= $2) AND NOT EXISTS (SELECT 1 FROM "
                             "opaque_link_object l WHERE l.link_id = $3 AND l.object_id = c.object_id AND l.held) "
                             "ORDER BY c.kind, c.object_id",
                             kObjectColumns),
                 pqxx::params{vaultId, static_cast<int64_t>(generation), linkId}))
            out.push_back(objectFrom(r));
        return out;
    });
}

void OpaqueChain::setObjectHash(const uint32_t vaultId, const ObjectId& id, const std::string& hash) {
    using namespace opaque_chain_query;
    Transactions::exec("OpaqueChain::setObjectHash", [&](pqxx::work& txn) {
        txn.exec("UPDATE opaque_chain_object SET hash = $3 WHERE vault_id = $1 AND object_id = $2::uuid",
                 pqxx::params{vaultId, toUuid(id), hash});
    });
}

void OpaqueChain::setObjectBytes(const uint32_t vaultId, const ObjectId& id, const std::vector<uint8_t>& bytes) {
    using namespace opaque_chain_query;
    Transactions::exec("OpaqueChain::setObjectBytes", [&](pqxx::work& txn) {
        txn.exec("UPDATE opaque_chain_object SET bytes = $3::bytea, hash = $4, size_bytes = $5 WHERE vault_id = $1 AND "
                 "object_id = $2::uuid",
                 pqxx::params{vaultId, toUuid(id), encoding::to_hex_bytea(bytes), blakeHex(bytes),
                              static_cast<int64_t>(bytes.size())});
    });
}

std::optional<ContentFile> OpaqueChain::contentFile(const uint32_t vaultId, const ObjectId& fileUid) {
    using namespace opaque_chain_query;
    return Transactions::exec("OpaqueChain::contentFile", [&](pqxx::work& txn) -> std::optional<ContentFile> {
        const auto f = txn.exec("SELECT e.id, f.encryption_iv, f.size_bytes, f.encrypted_with_key_version FROM files f JOIN fs_entry e ON "
                                "e.id = f.fs_entry_id WHERE e.vault_id = $1 AND f.object_uid = $2::uuid",
                                pqxx::params{vaultId, toUuid(fileUid)});
        if (f.empty() || f[0][1].is_null()) return std::nullopt;
        // The backing path, as fs::model::Entry builds it: the backing root, then every ancestor's alias below the
        // global root (nearest last), then the file's own.
        const auto chain = txn.exec(
            "WITH RECURSIVE up AS ("
            "  SELECT id, parent_id, base32_alias, 0 AS depth, ARRAY[id] AS seen FROM fs_entry WHERE id = $1 "
            "  UNION ALL "
            "  SELECT p.id, p.parent_id, p.base32_alias, up.depth + 1, up.seen || p.id FROM fs_entry p JOIN up "
            "  ON p.id = up.parent_id WHERE p.id <> ALL(up.seen)"
            ") SELECT base32_alias FROM up WHERE parent_id IS NOT NULL AND base32_alias IS NOT NULL ORDER BY depth DESC",
            pqxx::params{f[0][0].as<int64_t>()});
        ContentFile out;
        out.path = paths::getBackingPath();
        for (const auto r : chain) out.path /= r[0].as<std::string>();
        out.generation_b64 = f[0][1].as<std::string>();
        out.plaintext_size = f[0][2].as<uint64_t>();
        out.key_version = f[0][3].is_null() ? 0 : f[0][3].as<uint32_t>();
        return out;
    });
}

void OpaqueChain::prune(const uint32_t vaultId, const uint64_t from) {
    Transactions::exec("OpaqueChain::prune", [&](pqxx::work& txn) {
        const auto f = static_cast<int64_t>(from);
        txn.exec("DELETE FROM opaque_chain_generation g USING opaque_chain c WHERE g.vault_id = $1 AND c.vault_id = $1 "
                 "AND g.generation < LEAST($2, c.head_generation)",
                 pqxx::params{vaultId, f});
        txn.exec("DELETE FROM opaque_chain_object WHERE vault_id = $1 AND last_generation IS NOT NULL AND "
                 "last_generation < $2",
                 pqxx::params{vaultId, f});
    });
}

std::optional<uint64_t> OpaqueChain::keepFrom(const uint32_t vaultId) {
    return Transactions::exec("OpaqueChain::keepFrom", [&](pqxx::work& txn) -> std::optional<uint64_t> {
        const auto r = txn.exec(
            "SELECT LEAST(MIN(GREATEST(p.head_generation - COALESCE(p.retention_sent, l.retention) + 1, 1)), "
            "  MAX(c.head_generation)) FROM opaque_chain c LEFT JOIN opaque_link l ON l.vault_id = c.vault_id AND "
            "  l.side = 'core' AND l.state = 'linked' LEFT JOIN opaque_link_publish p ON p.link_id = l.id AND "
            "  p.head_generation IS NOT NULL WHERE c.vault_id = $1",
            pqxx::params{vaultId});
        if (r.empty() || r[0][0].is_null()) return std::nullopt;
        return r[0][0].as<uint64_t>();
    });
}

// ---- per link

void OpaqueChain::seed(pqxx::transaction_base& txn, const uint32_t vaultId, const uint64_t generation,
                       const std::vector<uint8_t>& root, const std::string& hash,
                       const std::optional<std::string>& parentHash, const std::vector<SeedObject>& objects) {
    using namespace opaque_chain_query;
    if (root.empty() || generation == 0) throw std::invalid_argument("a seeded chain starts at a sealed root");
    if (blakeHex(root) != hash) throw std::runtime_error("the seeded root is not the generation the copy holds");
    const auto g = static_cast<int64_t>(generation);
    const auto created = txn.exec("INSERT INTO opaque_chain (vault_id, head_generation) VALUES ($1, $2) "
                                  "ON CONFLICT (vault_id) DO NOTHING RETURNING 1",
                                  pqxx::params{vaultId, g});
    if (created.empty()) throw std::runtime_error("the vault has an opaque chain already");
    txn.exec("INSERT INTO opaque_chain_generation (vault_id, generation, root_sha256, hash, parent_hash, size_bytes, "
             "  bytes) VALUES ($1, $2, $3, $4, $5, $6, $7::bytea)",
             pqxx::params{vaultId, g, vl::vaultfmt::manifest::sha256Hex(root), hash, parentHash,
                          static_cast<int64_t>(root.size()), encoding::to_hex_bytea(root)});
    for (const auto& o : objects)
        txn.exec("INSERT INTO opaque_chain_object (vault_id, object_id, kind, size_bytes, hash, generation, file_uid, "
                 "  first_generation, bytes) VALUES ($1, $2::uuid, $3, $4, $5, $6, $7::uuid, $8, $9::bytea) "
                 "ON CONFLICT (vault_id, object_id) DO NOTHING",
                 pqxx::params{vaultId, toUuid(o.id), o.kind, static_cast<int64_t>(o.size), o.hash, o.generation,
                              o.file_uid ? std::optional<std::string>(toUuid(*o.file_uid)) : std::nullopt, g,
                              o.bytes ? std::optional<std::string>(encoding::to_hex_bytea(*o.bytes)) : std::nullopt});
}

bool OpaqueChain::dropUnlessLinked(const uint32_t vaultId) {
    return Transactions::exec("OpaqueChain::dropUnlessLinked", [&](pqxx::work& txn) {
        if (!txn.exec("SELECT 1 FROM opaque_link WHERE vault_id = $1 AND side = 'core' AND state = 'linked' FOR SHARE",
                      pqxx::params{vaultId})
                 .empty())
            return false;
        txn.exec("DELETE FROM opaque_chain_object WHERE vault_id = $1", pqxx::params{vaultId});
        txn.exec("DELETE FROM opaque_chain_generation WHERE vault_id = $1", pqxx::params{vaultId});
        txn.exec("DELETE FROM opaque_chain WHERE vault_id = $1", pqxx::params{vaultId});
        return true;
    });
}

LinkPublish OpaqueLinkPublish::get(const uint32_t linkId) {
    using namespace opaque_chain_query;
    return Transactions::exec("OpaqueLinkPublish::get", [&](pqxx::work& txn) {
        LinkPublish s;
        s.link_id = linkId;
        const auto r = txn.exec("SELECT state, reason, detail, head_generation, retention_sent, reconciled, "
                                "objects_sent, bytes_sent, EXTRACT(EPOCH FROM published_at)::bigint, "
                                "EXTRACT(EPOCH FROM not_before)::bigint, incomplete_through, "
                                "EXTRACT(EPOCH FROM behind_since)::bigint, attempts, "
                                "EXTRACT(EPOCH FROM next_attempt_at)::bigint, head_hash, claim_key_version_sent, "
                                "claim_recipients_sent, claim_holder_fingerprint_sent FROM opaque_link_publish "
                                "WHERE link_id = $1",
                                pqxx::params{linkId});
        if (r.empty()) return s;
        s.state = r[0][0].as<std::string>();
        s.reason = opt<std::string>(r[0][1]);
        s.detail = opt<std::string>(r[0][2]);
        s.head_generation = opt<uint64_t>(r[0][3]);
        s.retention_sent = opt<uint32_t>(r[0][4]);
        s.reconciled = r[0][5].as<bool>();
        s.objects_sent = r[0][6].as<uint64_t>();
        s.bytes_sent = r[0][7].as<uint64_t>();
        s.published_at = optTime(r[0][8]);
        s.not_before = optTime(r[0][9]);
        s.incomplete_through = opt<uint64_t>(r[0][10]);
        s.behind_since = optTime(r[0][11]);
        s.attempts = r[0][12].as<uint32_t>();
        s.next_attempt_at = optTime(r[0][13]);
        s.head_hash = opt<std::string>(r[0][14]);
        s.claim_key_version_sent = opt<uint32_t>(r[0][15]);
        s.claim_recipients_sent = opt<std::string>(r[0][16]);
        s.claim_holder_fingerprint_sent = opt<std::string>(r[0][17]);
        return s;
    });
}

void OpaqueLinkPublish::save(const LinkPublish& s) {
    Transactions::exec("OpaqueLinkPublish::save", [&](pqxx::work& txn) {
        if (!opaque_chain_query::linkedForWrite(txn, s.link_id)) return;
        const auto detail = s.detail && s.detail->size() > 2000 ? std::optional(s.detail->substr(0, 2000)) : s.detail;
        txn.exec("INSERT INTO opaque_link_publish (link_id, state, reason, detail, head_generation, retention_sent, "
                 "  reconciled, objects_sent, bytes_sent, published_at, not_before, incomplete_through, behind_since, "
                 "  head_hash, claim_key_version_sent, claim_recipients_sent, claim_holder_fingerprint_sent, updated_at) "
                 "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, to_timestamp($10), to_timestamp($11), $12, "
                 "  to_timestamp($13), $14, $15, $16, $17, CURRENT_TIMESTAMP) "
                 "ON CONFLICT (link_id) DO UPDATE SET state = EXCLUDED.state, reason = EXCLUDED.reason, "
                 "  detail = EXCLUDED.detail, head_generation = EXCLUDED.head_generation, "
                 "  retention_sent = EXCLUDED.retention_sent, reconciled = EXCLUDED.reconciled, "
                 "  objects_sent = EXCLUDED.objects_sent, bytes_sent = EXCLUDED.bytes_sent, "
                 "  published_at = EXCLUDED.published_at, not_before = EXCLUDED.not_before, "
                 "  incomplete_through = EXCLUDED.incomplete_through, behind_since = EXCLUDED.behind_since, "
                 "  head_hash = EXCLUDED.head_hash, claim_key_version_sent = EXCLUDED.claim_key_version_sent, "
                 "  claim_recipients_sent = EXCLUDED.claim_recipients_sent, "
                 "  claim_holder_fingerprint_sent = EXCLUDED.claim_holder_fingerprint_sent, "
                 "  updated_at = CURRENT_TIMESTAMP",
                 pqxx::params{s.link_id, s.state, s.reason, detail,
                              s.head_generation ? std::optional<int64_t>(*s.head_generation) : std::nullopt,
                              s.retention_sent, s.reconciled, static_cast<int64_t>(s.objects_sent),
                              static_cast<int64_t>(s.bytes_sent),
                              s.published_at ? std::optional<int64_t>(*s.published_at) : std::nullopt,
                              s.not_before ? std::optional<int64_t>(*s.not_before) : std::nullopt,
                              s.incomplete_through ? std::optional<int64_t>(*s.incomplete_through) : std::nullopt,
                              s.behind_since ? std::optional<int64_t>(*s.behind_since) : std::nullopt,
                              s.head_generation ? s.head_hash : std::nullopt,
                              s.claim_key_version_sent ? std::optional<int64_t>(*s.claim_key_version_sent)
                                                       : std::nullopt,
                              s.claim_recipients_sent, s.claim_holder_fingerprint_sent});
    });
}

void OpaqueLinkPublish::schedule(const uint32_t linkId, const uint32_t attempts,
                                 const std::optional<std::time_t>& nextAttemptAt) {
    Transactions::exec("OpaqueLinkPublish::schedule", [&](pqxx::work& txn) {
        if (!opaque_chain_query::linkedForWrite(txn, linkId)) return;
        txn.exec("INSERT INTO opaque_link_publish (link_id, attempts, next_attempt_at) VALUES ($1, $2, to_timestamp($3)) "
                 "ON CONFLICT (link_id) DO UPDATE SET attempts = EXCLUDED.attempts, "
                 "  next_attempt_at = EXCLUDED.next_attempt_at, updated_at = CURRENT_TIMESTAMP",
                 pqxx::params{linkId, static_cast<int64_t>(attempts),
                              nextAttemptAt ? std::optional<int64_t>(*nextAttemptAt) : std::nullopt});
    });
}

std::vector<BehindLink> OpaqueLinkPublish::behindSince(const std::time_t cutoff) {
    using namespace opaque_chain_query;
    return Transactions::exec("OpaqueLinkPublish::behindSince", [&](pqxx::work& txn) {
        std::vector<BehindLink> out;
        for (const auto r : txn.exec("SELECT p.link_id, l.vault_id, p.state, p.reason, "
                                     "  EXTRACT(EPOCH FROM COALESCE(p.behind_since, p.updated_at))::bigint "
                                     "FROM opaque_link_publish p JOIN opaque_link l ON l.id = p.link_id "
                                     "WHERE l.side = 'core' AND l.state = 'linked' AND l.vault_id IN "
                                     "(SELECT id FROM vault WHERE deleted_at IS NULL) AND "
                                     "(p.state = 'failed' OR (p.state IN ('behind', 'publishing') AND "
                                     "p.behind_since IS NOT NULL AND p.behind_since <= to_timestamp($1))) "
                                     "ORDER BY COALESCE(p.behind_since, p.updated_at), p.link_id",
                                     pqxx::params{static_cast<int64_t>(cutoff)}))
            out.push_back({r[0].as<uint32_t>(), r[1].as<uint32_t>(), r[2].as<std::string>(), opt<std::string>(r[3]),
                           static_cast<std::time_t>(r[4].as<int64_t>())});
        return out;
    });
}

std::optional<LinkObject> OpaqueLinkPublish::object(const uint32_t linkId, const ObjectId& id) {
    using namespace opaque_chain_query;
    return Transactions::exec("OpaqueLinkPublish::object", [&](pqxx::work& txn) -> std::optional<LinkObject> {
        const auto r = txn.exec("SELECT seq, size_bytes, hash, held, introduced FROM opaque_link_object WHERE "
                                "link_id = $1 AND object_id = $2::uuid",
                                pqxx::params{linkId, toUuid(id)});
        if (r.empty()) return std::nullopt;
        return LinkObject{id, r[0][0].as<uint64_t>(), r[0][1].as<uint64_t>(), r[0][2].as<std::string>(),
                          r[0][3].as<bool>(), r[0][4].as<bool>()};
    });
}

void OpaqueLinkPublish::intend(const uint32_t linkId, const LinkObject& o) {
    using namespace opaque_chain_query;
    Transactions::exec("OpaqueLinkPublish::intend", [&](pqxx::work& txn) {
        if (!opaque_chain_query::linkedForWrite(txn, linkId)) return;
        txn.exec("INSERT INTO opaque_link_object (link_id, object_id, seq, size_bytes, hash) VALUES ($1, $2::uuid, $3, "
                 "$4, $5) ON CONFLICT (link_id, object_id) DO NOTHING",
                 pqxx::params{linkId, toUuid(o.id), static_cast<int64_t>(o.seq), static_cast<int64_t>(o.size), o.hash});
    });
}

void OpaqueLinkPublish::markHeld(const uint32_t linkId, const ObjectId& id) {
    using namespace opaque_chain_query;
    Transactions::exec("OpaqueLinkPublish::markHeld", [&](pqxx::work& txn) {
        if (!opaque_chain_query::linkedForWrite(txn, linkId)) return;
        txn.exec("UPDATE opaque_link_object SET held = TRUE WHERE link_id = $1 AND object_id = $2::uuid",
                 pqxx::params{linkId, toUuid(id)});
    });
}

void OpaqueLinkPublish::markIntroduced(const uint32_t linkId, const std::vector<ObjectId>& ids) {
    using namespace opaque_chain_query;
    if (ids.empty()) return;
    Transactions::exec("OpaqueLinkPublish::markIntroduced", [&](pqxx::work& txn) {
        if (!opaque_chain_query::linkedForWrite(txn, linkId)) return;
        txn.exec("UPDATE opaque_link_object SET introduced = TRUE WHERE link_id = $1 AND object_id = ANY ($2::uuid[])",
                 pqxx::params{linkId, uuidArray(ids)});
    });
}

void OpaqueLinkPublish::seed(const uint32_t linkId, const std::vector<LinkObject>& objects) {
    using namespace opaque_chain_query;
    if (objects.empty()) return;
    Transactions::exec("OpaqueLinkPublish::seed", [&](pqxx::work& txn) {
        if (!opaque_chain_query::linkedForWrite(txn, linkId)) return;
        for (const auto& o : objects)
            txn.exec("INSERT INTO opaque_link_object (link_id, object_id, seq, size_bytes, hash, held, introduced) "
                     "VALUES ($1, $2::uuid, $3, $4, $5, TRUE, $6) ON CONFLICT (link_id, object_id) DO UPDATE SET "
                     "  seq = EXCLUDED.seq, size_bytes = EXCLUDED.size_bytes, hash = EXCLUDED.hash, held = TRUE, "
                     "  introduced = EXCLUDED.introduced",
                     pqxx::params{linkId, toUuid(o.id), static_cast<int64_t>(o.seq), static_cast<int64_t>(o.size),
                                  o.hash, o.introduced});
    });
}

std::vector<ObjectId> OpaqueLinkPublish::heldNotIntroduced(const uint32_t linkId, const std::size_t limit) {
    using namespace opaque_chain_query;
    return Transactions::exec("OpaqueLinkPublish::heldNotIntroduced", [&](pqxx::work& txn) {
        std::vector<ObjectId> out;
        for (const auto r : txn.exec("SELECT object_id::text FROM opaque_link_object WHERE link_id = $1 AND held AND "
                                     "NOT introduced ORDER BY seq, object_id LIMIT $2",
                                     pqxx::params{linkId, static_cast<int64_t>(limit)}))
            out.push_back(fromUuid(r[0].as<std::string>()));
        return out;
    });
}

std::vector<ObjectId> OpaqueLinkPublish::deletable(const uint32_t linkId, const uint32_t vaultId,
                                                   const uint64_t oldestRetained) {
    using namespace opaque_chain_query;
    return Transactions::exec("OpaqueLinkPublish::deletable", [&](pqxx::work& txn) {
        std::vector<ObjectId> out;
        for (const auto r : txn.exec("SELECT l.object_id::text FROM opaque_link_object l LEFT JOIN opaque_chain_object c "
                                     "ON c.vault_id = $2 AND c.object_id = l.object_id WHERE l.link_id = $1 AND l.held "
                                     "AND (c.object_id IS NULL OR (c.last_generation IS NOT NULL AND "
                                     "c.last_generation < $3)) ORDER BY l.object_id",
                                     pqxx::params{linkId, vaultId, static_cast<int64_t>(oldestRetained)}))
            out.push_back(fromUuid(r[0].as<std::string>()));
        return out;
    });
}

void OpaqueLinkPublish::forget(const uint32_t linkId, const std::vector<ObjectId>& ids) {
    using namespace opaque_chain_query;
    if (ids.empty()) return;
    Transactions::exec("OpaqueLinkPublish::forget", [&](pqxx::work& txn) {
        if (!opaque_chain_query::linkedForWrite(txn, linkId)) return;
        txn.exec("DELETE FROM opaque_link_object WHERE link_id = $1 AND object_id = ANY ($2::uuid[])",
                 pqxx::params{linkId, uuidArray(ids)});
    });
}

OpaqueLinkPublish::Held OpaqueLinkPublish::held(const uint32_t linkId) {
    return Transactions::exec("OpaqueLinkPublish::held", [&](pqxx::work& txn) {
        const auto r = txn.exec("SELECT count(*), COALESCE(sum(size_bytes), 0) FROM opaque_link_object WHERE "
                                "link_id = $1 AND held",
                                pqxx::params{linkId});
        return Held{r[0][0].as<uint64_t>(), r[0][1].as<uint64_t>()};
    });
}

}
