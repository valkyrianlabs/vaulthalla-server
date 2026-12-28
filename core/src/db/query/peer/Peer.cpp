#include "db/query/peer/Peer.hpp"

#include "db/Rows.hpp"
#include "db/Transactions.hpp"
#include "db/encoding/bytea.hpp"
#include "device/Crypto.hpp"
#include "ops/Error.hpp"

#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <exception>

namespace vh::db::query::peer {

namespace {

using json = nlohmann::json;

constexpr auto kRecordedProbe = std::chrono::seconds(10);
std::atomic<bool> recorded{false};
// steady_clock ticks of the last probe; 0 is "never asked".
std::atomic<std::chrono::steady_clock::rep> lastRecordedProbe{0};

constexpr const char* kPeerColumns = R"SQL(
    id, node_id, name, spki_sha256, next_spki_sha256, rotate_counter, attest_public_keys::text AS attest_public_keys,
    wrap_public_key, endpoints::text AS endpoints, sharing, api_only, introduction_address, price_pair_permissions, price_pair_radius, proxy_serve, proxy_allow, proxy_peer_serves, proxy_peer_allows,
    proxy_addresses::text AS proxy_addresses, proxy_stopped::text AS proxy_stopped, proxy_speed, approved_by, compared_by, peer_protocol, product_version,
    EXTRACT(EPOCH FROM linked_at)::BIGINT AS linked_at, EXTRACT(EPOCH FROM last_seen_at)::BIGINT AS last_seen_at,
    EXTRACT(EPOCH FROM revoked_at)::BIGINT AS revoked_at
)SQL";

std::string selectPeers(const std::string& where) { return std::string("SELECT ") + kPeerColumns + " FROM peer " + where; }

vh::peer::Key32 key32(const std::vector<uint8_t>& raw) {
    vh::peer::Key32 out{};
    if (raw.size() == out.size()) std::ranges::copy(raw, out.begin());
    return out;
}

Record peerFromRow(const pqxx::row_ref row) {
    Record r;
    r.id = row["id"].as<uint32_t>();
    r.node_id = row["node_id"].as<std::string>();
    r.name = row["name"].as<std::string>();
    r.spki_sha256 = row["spki_sha256"].as<std::string>();
    if (!row["next_spki_sha256"].is_null()) r.next_spki_sha256 = row["next_spki_sha256"].as<std::string>();
    r.rotate_counter = row["rotate_counter"].as<uint64_t>();
    for (const auto& k : json::parse(row["attest_public_keys"].as<std::string>()))
        if (k.is_string())
            if (const auto raw = vh::device::crypto::fromBase64(k.get<std::string>()); raw && raw->size() == 32)
                r.attest_public_keys.push_back(key32(*raw));
    r.wrap_public_key = key32(encoding::from_hex_bytea(row["wrap_public_key"].as<std::string>()));
    // Written by this server only (validated on the way in): what it stored, it reads back.
    try {
        r.endpoints = vh::peer::endpointsFromJson(json::parse(row["endpoints"].as<std::string>()));
    } catch (const ops::Error&) {
        r.endpoints.clear();
    }
    r.api_only = row["api_only"].as<bool>();
    r.price_pair_permissions = row["price_pair_permissions"].as<uint32_t>();
    r.price_pair_radius = row["price_pair_radius"].as<uint32_t>();
    if (!row["introduction_address"].is_null()) r.introduction_address = row["introduction_address"].as<std::string>();
    r.proxy.serve = row["proxy_serve"].as<std::optional<bool>>();
    r.proxy.allow = row["proxy_allow"].as<std::optional<bool>>();
    r.proxy.peer_serves = row["proxy_peer_serves"].as<std::optional<bool>>();
    r.proxy.peer_allows = row["proxy_peer_allows"].as<std::optional<bool>>();
    r.proxy.addresses = json::parse(row["proxy_addresses"].as<std::string>()).get<std::vector<std::string>>();
    r.proxy.stopped = json::parse(row["proxy_stopped"].as<std::string>()).get<std::vector<std::string>>();
    r.proxy.speed = row["proxy_speed"].as<std::optional<uint64_t>>();
    r.sharing = row["sharing"].as<std::string>();
    if (!row["approved_by"].is_null()) r.approved_by = row["approved_by"].as<uint32_t>();
    r.compared_by = row["compared_by"].as<std::string>();
    r.peer_protocol = row["peer_protocol"].as<uint32_t>();
    r.product_version = row["product_version"].as<std::string>();
    r.linked_at = static_cast<std::time_t>(row["linked_at"].as<int64_t>());
    if (!row["last_seen_at"].is_null()) r.last_seen_at = static_cast<std::time_t>(row["last_seen_at"].as<int64_t>());
    if (!row["revoked_at"].is_null()) r.revoked_at = static_cast<std::time_t>(row["revoked_at"].as<int64_t>());
    return r;
}

std::optional<Record> onePeer(const pqxx::result& res) {
    if (res.empty()) return std::nullopt;
    return peerFromRow(res.one_row_ref());
}

std::string keysJson(const std::vector<vh::peer::Key32>& keys) {
    json out = json::array();
    for (const auto& k : keys) out.push_back(vh::device::crypto::toBase64(k));
    return out.dump();
}

}

std::optional<Record> Peers::byId(const uint32_t id) {
    return Transactions::read("Peers::byId", [&](pqxx::transaction_base& txn) {
        return onePeer(txn.exec(selectPeers("WHERE id = $1"), pqxx::params{id}));
    });
}

std::optional<Record> Peers::liveBySpki(const std::string& spkiHex) {
    return Transactions::read("Peers::liveBySpki", [&](pqxx::transaction_base& txn) {
        return onePeer(txn.exec(selectPeers("WHERE revoked_at IS NULL AND (spki_sha256 = $1 OR next_spki_sha256 = $1) "
                                            "ORDER BY (spki_sha256 = $1) DESC, id LIMIT 1"),
                                pqxx::params{spkiHex}));
    });
}

std::optional<Record> Peers::liveByNodeId(const std::string& nodeId) {
    return Transactions::read("Peers::liveByNodeId", [&](pqxx::transaction_base& txn) {
        return onePeer(txn.exec(selectPeers("WHERE revoked_at IS NULL AND node_id = $1"), pqxx::params{nodeId}));
    });
}

bool Peers::spkiKnown(const std::string& spkiHex) {
    return Transactions::read("Peers::spkiKnown", [&](pqxx::transaction_base& txn) {
        return !txn.exec("SELECT 1 FROM peer WHERE spki_sha256 = $1 OR next_spki_sha256 = $1 LIMIT 1",
                         pqxx::params{spkiHex})
                    .empty();
    });
}

std::vector<Record> Peers::listAll() {
    return Transactions::read("Peers::listAll", [&](pqxx::transaction_base& txn) {
        return mapRows(txn.exec(selectPeers("ORDER BY id")), peerFromRow);
    });
}

std::vector<Record> Peers::listLive() {
    return Transactions::read("Peers::listLive", [&](pqxx::transaction_base& txn) {
        return mapRows(txn.exec(selectPeers("WHERE revoked_at IS NULL ORDER BY id")), peerFromRow);
    });
}

bool Peers::anyRecorded() {
    if (recorded.load(std::memory_order_acquire)) return true;
    const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
    auto last = lastRecordedProbe.load(std::memory_order_acquire);
    const auto every = std::chrono::duration_cast<std::chrono::steady_clock::duration>(kRecordedProbe).count();
    if (last != 0 && now - last < every) return false;
    if (!lastRecordedProbe.compare_exchange_strong(last, now, std::memory_order_acq_rel)) return false;  // another asks
    try {
        const bool any = Transactions::read("Peers::anyRecorded", [&](pqxx::transaction_base& txn) {
            return txn.exec("SELECT EXISTS (SELECT 1 FROM peer)").one_field_ref().as<bool>();
        });
        if (any) recorded.store(true, std::memory_order_release);
        return any;
    } catch (const std::exception&) {
        return false;
    }
}

void Peers::forgetRecordedForTesting() {
    recorded.store(false, std::memory_order_release);
    lastRecordedProbe.store(0, std::memory_order_release);
}

std::size_t Peers::countLive() {
    return Transactions::read("Peers::countLive", [&](pqxx::transaction_base& txn) {
        return txn.exec("SELECT count(*) FROM peer WHERE revoked_at IS NULL").one_field_ref().as<std::size_t>();
    });
}

Record Peers::upgrade(uint32_t id, const NewPeer& p) {
    return Transactions::exec("Peers::upgrade", [&](pqxx::work& txn) {
        // Keep the original row, local name and permissions. Only accept the card just compared for this live pin.
        const auto changed = txn.exec(
            "UPDATE peer SET api_only = false, approved_by = $4, compared_by = $5, attest_public_keys = $6::jsonb, "
            "wrap_public_key = $7, proxy_serve = $8, proxy_allow = $9 "
            "WHERE id = $1 AND node_id = $2 AND spki_sha256 = $3 AND revoked_at IS NULL AND api_only",
            pqxx::params{id, p.node_id, p.spki_sha256, p.approved_by, p.compared_by, keysJson(p.attest_public_keys),
                         encoding::to_hex_bytea(std::vector<uint8_t>(p.wrap_public_key.begin(), p.wrap_public_key.end())),
                         p.proxy.serve, p.proxy.allow});
        if (!changed.affected_rows()) throw ops::Conflict("the API link changed during pairing");
        return peerFromRow(txn.exec(selectPeers("WHERE id = $1"), pqxx::params{id}).one_row_ref());
    });
}

void Peers::setIntroduction(uint32_t id, const std::optional<std::string>& address, uint32_t permissions, uint32_t radius) {
    Transactions::exec("Peers::setIntroduction", [&](pqxx::work& txn) {
        if (!txn.exec("UPDATE peer SET introduction_address = $2, price_pair_permissions = $3, price_pair_radius = $4 WHERE id = $1 AND revoked_at IS NULL",
                      pqxx::params{id, address, permissions, radius}).affected_rows())
            throw ops::Conflict("this server is no longer linked");
    });
}

Record Peers::setProxy(const uint32_t id, const vh::peer::ProxySwitches& switches) {
    return Transactions::exec("Peers::setProxy", [&](pqxx::work& txn) {
        if (!txn.exec("UPDATE peer SET proxy_serve = COALESCE($2::boolean, proxy_serve), proxy_allow = COALESCE($3::boolean, proxy_allow), "
                      "proxy_speed = CASE WHEN $4::bigint IS NULL THEN proxy_speed ELSE NULLIF($4::bigint, 0) END "
                      "WHERE id = $1 AND revoked_at IS NULL", pqxx::params{id, switches.serve, switches.allow, switches.speed}).affected_rows())
            throw ops::Conflict("this server is no longer linked");
        return *onePeer(txn.exec(selectPeers("WHERE id = $1"), id));
    });
}

std::optional<Peers::ProxyOffer> Peers::setProxyOffer(const uint32_t id, const std::optional<bool>& serves, const std::optional<bool>& allows,
                                                      const std::vector<std::string>& addresses, const std::vector<std::string>& stopped) {
    return Transactions::exec("Peers::setProxyOffer", [&](pqxx::work& txn) -> std::optional<ProxyOffer> {
        auto before = onePeer(txn.exec(selectPeers("WHERE id = $1 AND revoked_at IS NULL FOR UPDATE"), id));
        if (!before) return std::nullopt;
        txn.exec("UPDATE peer SET "
                 "proxy_allow = CASE WHEN $2::boolean AND proxy_peer_serves IS NOT TRUE AND NOT proxy_allow THEN NULL ELSE proxy_allow END, "
                 "proxy_serve = CASE WHEN $3::boolean AND proxy_peer_allows IS NOT TRUE AND NOT proxy_serve THEN NULL ELSE proxy_serve END, "
                 "proxy_peer_serves = $2, proxy_peer_allows = $3, proxy_addresses = $4::jsonb, "
                 "proxy_stopped = $5::jsonb WHERE id = $1",
                 pqxx::params{id, serves, allows, json(addresses).dump(), json(stopped).dump()});
        return ProxyOffer{.before = std::move(*before), .now = *onePeer(txn.exec(selectPeers("WHERE id = $1"), id))};
    });
}

bool Peers::proxyStopped(const std::string& nodeId, const std::string& linkId) {
    return Transactions::read("Peers::proxyStopped", [&](pqxx::transaction_base& txn) {
        return !txn.exec("SELECT 1 FROM peer WHERE node_id = $1 AND revoked_at IS NULL AND jsonb_exists(proxy_stopped, $2) LIMIT 1",
                         pqxx::params{nodeId, linkId}).empty();
    });
}

std::optional<Record> Peers::latestByNodeId(const std::string& nodeId) {
    return Transactions::read("Peers::latestByNodeId", [&](pqxx::transaction_base& txn) {
        return onePeer(txn.exec(selectPeers("WHERE node_id = $1 ORDER BY revoked_at IS NULL DESC, id DESC LIMIT 1"),
                                pqxx::params{nodeId}));
    });
}

Record Peers::insert(const NewPeer& p) {
    try {
        return Transactions::exec("Peers::insert", [&](pqxx::work& txn) {
            // Automatic discovery must never undo unlink, including a new key for a revoked node.
            if (p.compared_by == "price_policy" && (!p.api_only || p.approved_by ||
                !txn.exec("SELECT 1 FROM peer WHERE node_id = $1 OR spki_sha256 = $2 OR next_spki_sha256 = $2",
                          pqxx::params{p.node_id, p.spki_sha256}).empty()))
                throw ops::Conflict("automatic pairing requires a new API-only peer");
            // A key a live row announced as its next one is that peer's too.
            if (!txn.exec("SELECT 1 FROM peer WHERE revoked_at IS NULL AND next_spki_sha256 = $1",
                          pqxx::params{p.spki_sha256})
                     .empty())
                throw ops::Conflict("this server key is already linked here");
            const auto res = txn.exec(
                "INSERT INTO peer (node_id, name, spki_sha256, attest_public_keys, wrap_public_key, endpoints, "
                "approved_by, compared_by, peer_protocol, product_version, api_only, proxy_serve, proxy_allow, last_seen_at) "
                "VALUES ($1, $2, $3, $4::jsonb, $5, $6::jsonb, $7, $8, $9, $10, $11, $12, $13, CURRENT_TIMESTAMP) RETURNING id",
                pqxx::params{p.node_id, p.name, p.spki_sha256, keysJson(p.attest_public_keys),
                             encoding::to_hex_bytea(std::vector<uint8_t>(p.wrap_public_key.begin(),
                                                                         p.wrap_public_key.end())),
                             vh::peer::toJson(p.endpoints).dump(), p.approved_by, p.compared_by, p.peer_protocol,
                             p.product_version, p.api_only, p.proxy.serve, p.proxy.allow});
            const auto id = res.one_field_ref().as<uint32_t>();
            recorded.store(true, std::memory_order_release);
            return peerFromRow(txn.exec(selectPeers("WHERE id = $1"), pqxx::params{id}).one_row_ref());
        });
    } catch (const pqxx::unique_violation&) {
        throw ops::Conflict("this server is already linked here (unlink it first to link it again)");
    }
}

std::optional<Record> Peers::rename(const uint32_t id, const std::string& name) {
    return Transactions::exec("Peers::rename", [&](pqxx::work& txn) -> std::optional<Record> {
        if (txn.exec("UPDATE peer SET name = $2 WHERE id = $1", pqxx::params{id, name}).affected_rows() == 0)
            return std::nullopt;
        return onePeer(txn.exec(selectPeers("WHERE id = $1"), pqxx::params{id}));
    });
}

std::optional<Record> Peers::revoke(const uint32_t id) {
    return Transactions::exec("Peers::revoke", [&](pqxx::work& txn) -> std::optional<Record> {
        txn.exec("UPDATE peer SET revoked_at = CURRENT_TIMESTAMP, next_spki_sha256 = NULL "
                 "WHERE id = $1 AND revoked_at IS NULL",
                 pqxx::params{id});
        return onePeer(txn.exec(selectPeers("WHERE id = $1"), pqxx::params{id}));
    });
}

std::size_t Peers::revokeAllExcept(const std::vector<uint32_t>& keep) {
    return Transactions::exec("Peers::revokeAllExcept", [&](pqxx::work& txn) {
        std::string ids = "{";
        for (std::size_t i = 0; i < keep.size(); ++i) ids += (i ? "," : "") + std::to_string(keep[i]);
        ids += "}";
        return static_cast<std::size_t>(
            txn.exec("UPDATE peer SET revoked_at = CURRENT_TIMESTAMP, next_spki_sha256 = NULL "
                     "WHERE revoked_at IS NULL AND NOT (id = ANY($1::bigint[]))",
                     pqxx::params{ids})
                .affected_rows());
    });
}

void Peers::setEndpoints(const uint32_t id, const std::vector<vh::peer::Endpoint>& endpoints) {
    Transactions::exec("Peers::setEndpoints", [&](pqxx::work& txn) {
        txn.exec("UPDATE peer SET endpoints = $2::jsonb WHERE id = $1 AND revoked_at IS NULL",
                 pqxx::params{id, vh::peer::toJson(endpoints).dump()});
    });
}

void Peers::recordHello(const uint32_t id, const uint32_t peerProtocol, const std::string& productVersion) {
    Transactions::exec("Peers::recordHello", [&](pqxx::work& txn) {
        txn.exec("UPDATE peer SET peer_protocol = $2, product_version = $3, last_seen_at = CURRENT_TIMESTAMP "
                 "WHERE id = $1 AND revoked_at IS NULL",
                 pqxx::params{id, peerProtocol, productVersion});
    });
}

void Peers::touch(const uint32_t id) {
    Transactions::exec("Peers::touch", [&](pqxx::work& txn) {
        txn.exec("UPDATE peer SET last_seen_at = CURRENT_TIMESTAMP WHERE id = $1 AND revoked_at IS NULL",
                 pqxx::params{id});
    });
}

bool Peers::announceNext(const uint32_t id, const std::string& nextSpki, const uint64_t counter) {
    return Transactions::exec("Peers::announceNext", [&](pqxx::work& txn) {
        return txn.exec("UPDATE peer SET next_spki_sha256 = $2, rotate_counter = $3 "
                        "WHERE id = $1 AND revoked_at IS NULL AND rotate_counter < $3 AND spki_sha256 <> $2",
                        pqxx::params{id, nextSpki, static_cast<int64_t>(counter)})
                   .affected_rows() == 1;
    });
}

bool Peers::promoteNext(const uint32_t id, const std::string& spkiHex) {
    return Transactions::exec("Peers::promoteNext", [&](pqxx::work& txn) {
        return txn.exec("UPDATE peer SET spki_sha256 = next_spki_sha256, next_spki_sha256 = NULL "
                        "WHERE id = $1 AND revoked_at IS NULL AND next_spki_sha256 = $2",
                        pqxx::params{id, spkiHex})
                   .affected_rows() == 1;
    });
}

}
