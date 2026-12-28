#include "db/query/share/Package.hpp"

#include "db/Transactions.hpp"
#include "db/encoding/bytea.hpp"
#include "db/encoding/timestamp.hpp"

#include <nlohmann/json.hpp>
#include <pqxx/pqxx>

#include <stdexcept>
#include <unordered_map>

namespace vh::db::query::share {

namespace package_query_detail {

[[nodiscard]] std::string lines(const std::vector<std::string>& values) {
    std::string out;
    for (const auto& value : values) out += (out.empty() ? "" : "\n") + value;
    return out;
}

template <typename T>
[[nodiscard]] std::string arrayOf(const std::vector<T>& values) {
    std::string out = "{";
    for (const auto& value : values) {
        if (out.size() > 1) out += ',';
        if constexpr (std::is_arithmetic_v<T>) out += std::to_string(value);
        else out += value;
    }
    return out + "}";
}

[[nodiscard]] std::optional<std::string> timeText(const std::optional<std::time_t>& value) {
    return value ? std::make_optional(vh::db::encoding::timestampToString(*value)) : std::nullopt;
}

void writeContents(pqxx::work& txn, const std::string& id, const std::optional<uint32_t> packedBy,
                   const std::vector<vh::share::PackagePick>& picks, const std::vector<vh::share::PackageMember>& members) {
    auto rows = nlohmann::json::array();
    for (const auto& pick : picks) rows.push_back({{"i", rows.size()}, {"e", pick.entry_id}, {"n", pick.include}});
    txn.exec(pqxx::prepped{"share_package_picks_clear"}, id);
    txn.exec(pqxx::prepped{"share_package_picks_insert"}, pqxx::params{id, rows.dump()});

    rows = nlohmann::json::array();
    for (const auto& member : members)
        rows.push_back({{"i", rows.size()}, {"e", member.entry_id}, {"d", member.directory}, {"p", member.path},
                        {"t", static_cast<int64_t>(member.modified)}});
    txn.exec(pqxx::prepped{"share_package_members_clear"}, id);
    txn.exec(pqxx::prepped{"share_package_members_insert"}, pqxx::params{id, rows.dump()});
    txn.exec(pqxx::prepped{"share_package_packed"}, pqxx::params{id, packedBy});
}

[[nodiscard]] Package::Ptr load(pqxx::work& txn, const std::string& id) {
    const auto res = txn.exec(pqxx::prepped{"share_package_get"}, id);
    return res.empty() ? nullptr : std::make_shared<vh::share::Package>(res.one_row_ref());
}

}
namespace package_detail = package_query_detail;

Package::Ptr Package::get(const std::string& id) {
    return Transactions::exec("share::Package::get", [&](pqxx::work& txn) { return package_detail::load(txn, id); });
}

std::vector<Package::Overview> Package::list(const uint32_t userId, const std::vector<uint32_t>& vaultIds) {
    return Transactions::exec("share::Package::list", [&](pqxx::work& txn) {
        std::vector<Overview> out;
        std::unordered_map<std::string, std::size_t> byId;
        std::vector<std::string> ids;
        for (const auto row : txn.exec(pqxx::prepped{"share_package_list"}, pqxx::params{userId, package_detail::arrayOf(vaultIds)})) {
            out.push_back({.package = std::make_shared<vh::share::Package>(row),
                           .owner = row["owner_name"].is_null() ? std::string{} : row["owner_name"].as<std::string>()});
            ids.push_back(out.back().package->link->id);
            byId.emplace(ids.back(), out.size() - 1);
        }
        for (const auto row : txn.exec(pqxx::prepped{"share_package_items"}, package_detail::arrayOf(ids))) {
            auto& overview = out[byId.at(row["share_id"].as<std::string>())];
            overview.items.push_back({.name = row["name"].as<std::string>(), .directory = row["directory"].as<bool>(),
                                      .files = row["files"].as<uint64_t>(), .size_bytes = row["size_bytes"].as<uint64_t>()});
            overview.mark += row["mark"].as<std::string>() + ";";
        }
        return out;
    });
}

Package::Ptr Package::create(const vh::share::Package& package, const std::vector<vh::share::PackagePick>& picks,
                             const std::vector<vh::share::PackageMember>& members) {
    const auto& link = *package.link;
    return Transactions::exec("share::Package::create", [&](pqxx::work& txn) {
        const auto id = txn.exec("INSERT INTO share_link (token_lookup_id, token_hash, created_by, vault_id, root_entry_id, "
                                 "  root_path, target_type, link_type, access_mode, allowed_ops, name, expires_at, disabled_at, notify, address) "
                                 "VALUES ($1, $2, $3, $4, $5, '/', 'package', 'access', $6, 0, $7, $8, $9, $10, $11) RETURNING id::text",
                                 pqxx::params{link.token_lookup_id, vh::db::encoding::to_hex_bytea(link.token_hash),
                                              link.created_by, link.vault_id, link.root_entry_id,
                                              vh::share::to_string(link.access_mode), link.name,
                                              package_detail::timeText(link.expires_at), package_detail::timeText(link.disabled_at),
                                              link.notify, link.address})
                            .one_field_ref()
                            .as<std::string>();
        txn.exec(pqxx::prepped{"share_package_insert"},
                 pqxx::params{id, package.recipient, package.sender, package.message, package_detail::lines(package.emails),
                              package.packed_by, package.published_at.has_value(), package.front});
        package_detail::writeContents(txn, id, package.packed_by, picks, members);
        return package_detail::load(txn, id);
    });
}

Package::Ptr Package::update(const std::string& id, const std::function<void(vh::share::Package&)>& change,
                             const std::vector<vh::share::PackagePick>* picks,
                             const std::vector<vh::share::PackageMember>* members) {
    return Transactions::exec("share::Package::update", [&](pqxx::work& txn) -> Ptr {
        txn.exec(pqxx::prepped{"share_package_lock"}, id);
        const auto found = package_detail::load(txn, id);
        if (!found) return nullptr;
        change(*found);
        const auto& package = *found;
        const auto& link = *package.link;
        txn.exec("UPDATE share_link SET updated_by = $2, access_mode = $3, name = $4, expires_at = $5, disabled_at = $6, notify = $7, "
                 "address = $8, token_lookup_id = $9, token_hash = $10 WHERE id = $1",
                 pqxx::params{link.id, link.updated_by, vh::share::to_string(link.access_mode), link.name,
                              package_detail::timeText(link.expires_at), package_detail::timeText(link.disabled_at), link.notify,
                              link.address, link.token_lookup_id, vh::db::encoding::to_hex_bytea(link.token_hash)});
        txn.exec(pqxx::prepped{"share_package_update"},
                 pqxx::params{link.id, package.recipient, package.sender, package.message, package_detail::lines(package.emails),
                              package.published_at.has_value(), package.front});
        if (picks && members) package_detail::writeContents(txn, link.id, package.packed_by, *picks, *members);
        return package_detail::load(txn, link.id);
    });
}

void Package::remove(const std::string& id) {
    Transactions::exec("share::Package::remove", [&](pqxx::work& txn) { txn.exec(pqxx::prepped{"share_package_delete"}, id); });
}

std::vector<vh::share::SavedPick> Package::picks(const std::string& id) {
    return Transactions::exec("share::Package::picks", [&](pqxx::work& txn) {
        const auto some = [](pqxx::field_ref field) {
            return field.is_null() ? std::nullopt : std::make_optional(field.as<uint32_t>());
        };
        std::vector<vh::share::SavedPick> out;
        for (const auto row : txn.exec(pqxx::prepped{"share_package_picks"}, id))
            out.push_back({.entry_id = some(row["entry_id"]), .include = row["included"].as<bool>(),
                           .folder_id = some(row["folder_id"]), .path = row["path"].as<std::string>()});
        return out;
    });
}

std::vector<vh::share::PackageMember> Package::members(const std::string& id) {
    return Transactions::exec("share::Package::members", [&](pqxx::work& txn) {
        const auto res = txn.exec(pqxx::prepped{"share_package_members"}, id);
        std::vector<vh::share::PackageMember> out;
        out.reserve(res.size());
        for (const auto row : res)
            out.push_back({.entry_id = row["entry_id"].is_null() ? std::nullopt
                                                                  : std::make_optional(row["entry_id"].as<uint32_t>()),
                           .directory = row["directory"].as<bool>(),
                           .path = row["path"].as<std::string>(),
                           .modified = static_cast<std::time_t>(row["modified"].as<int64_t>()),
                           .source = row["source"].as<std::string>(),
                           .rewritten = row["rewritten"].as<bool>()});
        return out;
    });
}

void Package::passEntry(pqxx::work& txn, const uint32_t from, const uint32_t to) {
    txn.exec(pqxx::prepped{"share_package_pick_pass"}, pqxx::params{from, to});
    txn.exec(pqxx::prepped{"share_package_member_pass"}, pqxx::params{from, to});
}

}
