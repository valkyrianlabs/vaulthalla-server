#include "db/query/peer/ProxyLink.hpp"

#include "db/Transactions.hpp"

#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

namespace vh::db::query::peer {

namespace proxy_link_detail {

[[nodiscard]] std::optional<std::time_t> timeOf(const pqxx::field_ref field) {
    return field.is_null() ? std::nullopt : std::make_optional(static_cast<std::time_t>(field.as<int64_t>()));
}

[[nodiscard]] vh::peer::proxy_lane::LinkInfo linkFrom(const pqxx::row_ref row) {
    return {.id = row["link_id"].as<std::string>(), .kind = row["kind"].as<std::string>(), .address = row["address"].as<std::optional<std::string>>(),
            .expires_at = timeOf(row["expires_at"])};
}

[[nodiscard]] std::vector<ProxyLink> rows(const pqxx::result& result) {
    std::vector<ProxyLink> out;
    out.reserve(static_cast<std::size_t>(result.size()));
    for (const auto row : result)
        out.push_back({.link = linkFrom(row), .node_id = row["node_id"].as<std::string>(), .used_at = timeOf(row["used_at"]),
                       .stopped_at = timeOf(row["stopped_at"]), .stopped_by = row["stopped_by"].as<std::optional<std::string>>().value_or("")});
    return out;
}

constexpr const char* kColumns =
    "SELECT node_id, link_id::text AS link_id, kind, address, extract(epoch FROM expires_at)::bigint AS expires_at, "
    "extract(epoch FROM used_at)::bigint AS used_at, extract(epoch FROM stopped_at)::bigint AS stopped_at, stopped_by FROM proxy_link ";

[[nodiscard]] std::optional<int64_t> seconds(const std::optional<std::time_t>& time) {
    return time ? std::make_optional(static_cast<int64_t>(*time)) : std::nullopt;
}

}
namespace proxy_detail = proxy_link_detail;

void ProxyLink::seen(const std::string& nodeId, const vh::peer::proxy_lane::LinkInfo& link) {
    Transactions::exec("ProxyLink::seen", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO proxy_link (node_id, link_id, kind, address, expires_at) VALUES ($1, $2, $3, $4, to_timestamp($5::bigint)) "
                 "ON CONFLICT (node_id, link_id) DO UPDATE SET kind = EXCLUDED.kind, address = EXCLUDED.address, "
                 "expires_at = EXCLUDED.expires_at, seen_at = CURRENT_TIMESTAMP",
                 pqxx::params{nodeId, link.id, link.kind, link.address, proxy_detail::seconds(link.expires_at)});
    });
}

void ProxyLink::used(const std::string& nodeId, const std::string& linkId) {
    Transactions::exec("ProxyLink::used", [&](pqxx::work& txn) {
        txn.exec("UPDATE proxy_link SET used_at = CURRENT_TIMESTAMP WHERE node_id = $1 AND link_id = $2", pqxx::params{nodeId, linkId});
    });
}

bool ProxyLink::setStopped(const std::string& nodeId, const std::string& linkId, const std::optional<std::string>& by) {
    return Transactions::exec("ProxyLink::setStopped", [&](pqxx::work& txn) {
        return txn.exec("UPDATE proxy_link SET stopped_at = CASE WHEN $3::text IS NOT NULL THEN COALESCE(stopped_at, CURRENT_TIMESTAMP) END, "
                        "stopped_by = $3 WHERE node_id = $1 AND link_id = $2", pqxx::params{nodeId, linkId, by}).affected_rows() > 0;
    });
}

std::vector<ProxyLink> ProxyLink::stopped() {
    return Transactions::exec("ProxyLink::stopped", [&](pqxx::work& txn) {
        return proxy_detail::rows(txn.exec(std::string(proxy_detail::kColumns) + "WHERE stopped_at IS NOT NULL ORDER BY stopped_at DESC, link_id"));
    });
}

std::vector<ProxyLink> ProxyLink::of(const std::string& nodeId) {
    return Transactions::exec("ProxyLink::of", [&](pqxx::work& txn) {
        return proxy_detail::rows(txn.exec(std::string(proxy_detail::kColumns) +
                                               "WHERE node_id = $1 AND (stopped_at IS NOT NULL OR (seen_at > now() - interval '90 days' "
                                               "AND (expires_at IS NULL OR expires_at > now()))) ORDER BY seen_at DESC, link_id LIMIT 2000",
                                           pqxx::params{nodeId}));
    });
}

void ProxyLink::prune() {
    Transactions::exec("ProxyLink::prune", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM proxy_link WHERE stopped_at IS NULL AND seen_at < now() - interval '1 year'");
    });
}

std::vector<vh::peer::proxy_lane::LinkInfo> ProxyLink::givenTo(const std::string& nodeId, const unsigned limit) {
    return Transactions::exec("ProxyLink::givenTo", [&](pqxx::work& txn) {
        std::vector<vh::peer::proxy_lane::LinkInfo> out;
        for (const auto row : txn.exec("SELECT l.id::text AS link_id, CASE WHEN p.share_id IS NULL THEN l.link_type ELSE 'package' END AS kind, "
                                       "l.address, extract(epoch FROM l.expires_at)::bigint AS expires_at, COALESCE(l.name, l.public_label, '') AS name "
                                       "FROM share_link l LEFT JOIN share_package p ON p.share_id = l.id "
                                       "WHERE COALESCE(p.front_node_id, l.via_node_id) = $1 AND l.revoked_at IS NULL AND l.disabled_at IS NULL "
                                       "AND (l.expires_at IS NULL OR l.expires_at > now()) AND (p.share_id IS NULL OR p.published_at IS NOT NULL) "
                                       "ORDER BY l.created_at DESC, l.id LIMIT $2", pqxx::params{nodeId, limit})) {
            auto link = proxy_detail::linkFrom(row);
            link.name = row["name"].as<std::string>();
            out.push_back(std::move(link));
        }
        return out;
    });
}

void ShareTraffic::add(const std::map<Key, uint64_t>& bytes) {
    if (bytes.empty()) return;
    auto rows = nlohmann::json::array();
    for (const auto& [key, n] : bytes)
        rows.push_back({{"h", static_cast<int64_t>(key.hour)}, {"n", key.party.node}, {"l", key.party.link}, {"b", n}});
    Transactions::exec("ShareTraffic::add", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO share_traffic (hour, node_id, link_id, bytes) "
                 "SELECT to_timestamp(h), n, l, b FROM jsonb_to_recordset($1::jsonb) AS t(h bigint, n text, l text, b bigint) "
                 "ON CONFLICT (hour, node_id, link_id) DO UPDATE SET bytes = share_traffic.bytes + EXCLUDED.bytes", pqxx::params{rows.dump()});
    });
}

std::map<ShareTraffic::Party, uint64_t> ShareTraffic::since(const std::time_t from) {
    return Transactions::exec("ShareTraffic::since", [&](pqxx::work& txn) {
        std::map<Party, uint64_t> out;
        for (const auto row : txn.exec("SELECT node_id, link_id, sum(bytes)::bigint AS bytes FROM share_traffic WHERE hour > to_timestamp($1::bigint) - interval '1 hour' "
                                       "GROUP BY node_id, link_id", pqxx::params{static_cast<int64_t>(from)}))
            out[{row["node_id"].as<std::string>(), row["link_id"].as<std::string>()}] = row["bytes"].as<uint64_t>();
        return out;
    });
}

std::map<std::time_t, uint64_t> ShareTraffic::hours() {
    return Transactions::exec("ShareTraffic::hours", [&](pqxx::work& txn) {
        std::map<std::time_t, uint64_t> out;
        for (const auto row : txn.exec("SELECT extract(epoch FROM hour)::bigint AS at, sum(bytes)::bigint AS bytes FROM share_traffic GROUP BY hour"))
            out[static_cast<std::time_t>(row["at"].as<int64_t>())] = row["bytes"].as<uint64_t>();
        return out;
    });
}

void ShareTraffic::prune() {
    Transactions::exec("ShareTraffic::prune", [&](pqxx::work& txn) {
        txn.exec("DELETE FROM share_traffic WHERE hour < now() - make_interval(days => $1::int)", pqxx::params{kKeptDays});
    });
}

}
