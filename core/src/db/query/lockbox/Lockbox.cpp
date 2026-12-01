#include "db/query/lockbox/Lockbox.hpp"

#include "db/Rows.hpp"
#include "db/Transactions.hpp"
#include "db/encoding/bytea.hpp"
#include "lockbox/Envelope.hpp"
#include "lockbox/Store.hpp"
#include "lockbox/Types.hpp"

#include <pqxx/pqxx>

#include <algorithm>
#include <stdexcept>

namespace vh::db::query::lockbox {
namespace lockbox_query_detail {

namespace lb = vh::lockbox;

bool isUuid(const std::string& value) { return lb::uuidBytes(value).has_value(); }

lb::Sha256 digest(const pqxx::row_ref row, const char* column) {
    const auto bytes = vh::db::encoding::from_hex_bytea(row[column].as<std::string>());
    if (bytes.size() != 32) throw std::runtime_error(std::string("lockbox.") + column + " is not 32 bytes");
    lb::Sha256 out{};
    std::ranges::copy(bytes, out.begin());
    return out;
}

std::string bytea(const lb::Sha256& d) { return vh::db::encoding::to_hex_bytea({d.begin(), d.end()}); }

template <typename T>
std::optional<T> opt(const pqxx::row_ref row, const char* column) {
    if (row[column].is_null()) return std::nullopt;
    return row[column].as<T>();
}

lb::Lockbox fromRow(const pqxx::row_ref row) {
    lb::Lockbox l;
    l.id = row["id"].as<std::string>();
    l.owner_id = row["owner_id"].as<uint32_t>();
    l.title = row["title"].as<std::string>();
    l.template_json = row["template"].as<std::string>();
    l.template_sha256 = digest(row, "template_sha256");
    l.token_lookup_id = row["token_lookup_id"].as<std::string>();
    l.token_hash = vh::db::encoding::from_hex_bytea(row["token_hash"].as<std::string>());
    l.opener_kind = lb::opener_kind_from_string(row["opener_kind"].as<std::string>());
    l.opener_device_id = opt<uint32_t>(row, "opener_device_id");
    l.opener_wrap = opt<std::string>(row, "opener_wrap");
    l.opener_key_sha256 = digest(row, "opener_key_sha256");
    l.state = lb::state_from_string(row["state"].as<std::string>());
    l.created_at = row["created_at"].as<std::time_t>();
    l.expires_at = row["expires_at"].as<std::time_t>();
    l.sealed_at = opt<std::time_t>(row, "sealed_at");
    l.sealed_until = opt<std::time_t>(row, "sealed_until");
    l.closed_at = opt<std::time_t>(row, "closed_at");
    l.submitter_address = opt<std::string>(row, "submitter_address");
    l.submitter_user_agent = opt<std::string>(row, "submitter_user_agent");
    return l;
}

std::vector<lb::Lockbox> fromResult(const pqxx::result& res) { return vh::db::mapRows(res, fromRow); }

std::optional<lb::Lockbox> first(const pqxx::result& res) {
    if (res.empty()) return std::nullopt;
    return fromResult(res).front();
}

// A Postgres text[] literal of state names (fixed lowercase words: nothing to escape).
std::string states(const std::vector<lb::State>& from) {
    std::string out = "{";
    for (std::size_t i = 0; i < from.size(); ++i) {
        if (i) out += ",";
        out += lb::to_string(from[i]);
    }
    return out + "}";
}

}

vh::lockbox::Lockbox Lockbox::insert(const vh::lockbox::NewLockbox& row) {
    namespace d = lockbox_query_detail;
    if (row.owner_id == 0) throw std::invalid_argument("Lockbox owner is required");
    if (!d::isUuid(row.token_lookup_id)) throw std::invalid_argument("Lockbox token lookup id must be a UUID");
    if (row.token_hash.empty()) throw std::invalid_argument("Lockbox token hash is required");
    return Transactions::exec("lockbox::Lockbox::insert", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"lockbox_insert"},
                                  pqxx::params{row.owner_id, row.title, row.template_json, d::bytea(row.template_sha256),
                                               row.token_lookup_id, vh::db::encoding::to_hex_bytea(row.token_hash),
                                               vh::lockbox::to_string(row.opener_kind), row.opener_device_id,
                                               row.opener_wrap, d::bytea(row.opener_key_sha256),
                                               static_cast<int64_t>(row.created_at),
                                               static_cast<int64_t>(row.expires_at)});
        return d::fromRow(res.one_row_ref());
    });
}

std::optional<vh::lockbox::Lockbox> Lockbox::get(const std::string& id) {
    namespace d = lockbox_query_detail;
    if (!d::isUuid(id)) return std::nullopt;
    return Transactions::exec("lockbox::Lockbox::get", [&](pqxx::work& txn) {
        return d::first(txn.exec(pqxx::prepped{"lockbox_get"}, pqxx::params{id}));
    });
}

std::optional<vh::lockbox::Lockbox> Lockbox::getByLookupId(const std::string& lookupId) {
    namespace d = lockbox_query_detail;
    if (!d::isUuid(lookupId)) return std::nullopt;
    return Transactions::exec("lockbox::Lockbox::getByLookupId", [&](pqxx::work& txn) {
        return d::first(txn.exec(pqxx::prepped{"lockbox_get_by_lookup_id"}, pqxx::params{lookupId}));
    });
}

std::vector<vh::lockbox::Lockbox> Lockbox::listForOwner(const uint32_t ownerId) {
    return Transactions::exec("lockbox::Lockbox::listForOwner", [&](pqxx::work& txn) {
        return lockbox_query_detail::fromResult(txn.exec(pqxx::prepped{"lockbox_list_for_owner"}, pqxx::params{ownerId}));
    });
}

std::vector<vh::lockbox::Lockbox> Lockbox::listAll() {
    return Transactions::exec("lockbox::Lockbox::listAll", [&](pqxx::work& txn) {
        return lockbox_query_detail::fromResult(txn.exec(pqxx::prepped{"lockbox_list_all"}));
    });
}

uint64_t Lockbox::countLive(const uint32_t ownerId) {
    return Transactions::exec("lockbox::Lockbox::countLive", [&](pqxx::work& txn) {
        return txn.exec(pqxx::prepped{"lockbox_count_live"}, pqxx::params{ownerId}).one_field().as<uint64_t>();
    });
}

std::optional<vh::lockbox::Lockbox> Lockbox::seal(const vh::lockbox::SealInput& input) {
    namespace d = lockbox_query_detail;
    if (!d::isUuid(input.id)) return std::nullopt;
    return Transactions::exec("lockbox::Lockbox::seal", [&](pqxx::work& txn) {
        return d::first(txn.exec(pqxx::prepped{"lockbox_seal"},
                                 pqxx::params{input.id, static_cast<int64_t>(input.sealed_at),
                                              static_cast<int64_t>(input.sealed_until), input.submitter_address,
                                              input.submitter_user_agent}));
    });
}

std::optional<vh::lockbox::Lockbox> Lockbox::transition(const std::string& id,
                                                        const std::vector<vh::lockbox::State>& from,
                                                        const vh::lockbox::State to, const std::time_t at) {
    namespace d = lockbox_query_detail;
    if (!d::isUuid(id) || from.empty()) return std::nullopt;
    return Transactions::exec("lockbox::Lockbox::transition", [&](pqxx::work& txn) {
        return d::first(txn.exec(pqxx::prepped{"lockbox_transition"},
                                 pqxx::params{id, d::states(from), vh::lockbox::to_string(to),
                                              static_cast<int64_t>(at)}));
    });
}

std::vector<vh::lockbox::Lockbox> Lockbox::expireDue(const std::time_t now) {
    return Transactions::exec("lockbox::Lockbox::expireDue", [&](pqxx::work& txn) {
        return lockbox_query_detail::fromResult(
            txn.exec(pqxx::prepped{"lockbox_expire_due"}, pqxx::params{static_cast<int64_t>(now)}));
    });
}

std::vector<vh::lockbox::Lockbox> Lockbox::markAllSealedLost(const std::time_t at) {
    return Transactions::exec("lockbox::Lockbox::markAllSealedLost", [&](pqxx::work& txn) {
        return lockbox_query_detail::fromResult(
            txn.exec(pqxx::prepped{"lockbox_mark_sealed_lost"}, pqxx::params{static_cast<int64_t>(at)}));
    });
}

bool Lockbox::removeTerminal(const std::string& id) {
    if (!lockbox_query_detail::isUuid(id)) return false;
    return Transactions::exec("lockbox::Lockbox::removeTerminal", [&](pqxx::work& txn) {
        return !txn.exec(pqxx::prepped{"lockbox_delete_terminal"}, pqxx::params{id}).empty();
    });
}

}
