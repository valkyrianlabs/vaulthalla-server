#include "db/query/peer/VaultPolicy.hpp"
#include "db/query/rbac/Rows.hpp"

#include "db/Transactions.hpp"
#include "rbac/role/Vault.hpp"

#include <pqxx/pqxx>
#include <nlohmann/json.hpp>

namespace vh::db::query::peer {

namespace {

std::optional<uint32_t> peerOptionalId(const pqxx::row_ref row, const char* column) {
    if (row[column].is_null()) return std::nullopt;
    return row[column].as<uint32_t>();
}

std::shared_ptr<vh::rbac::role::Vault> peerVaultRoleById(pqxx::work& txn, const std::optional<uint32_t> id) {
    if (!id) return nullptr;
    const auto res = txn.exec(pqxx::prepped{"vault_role_get_by_id"}, pqxx::params{*id});
    if (res.empty()) return nullptr;
    return std::make_shared<vh::rbac::role::Vault>(vh::db::query::rbac::vaultRoleFromRow(res.one_row_ref()));
}

}

LinkDefault VaultPolicy::get(const uint32_t peerId) {
    return Transactions::exec("peer::VaultPolicy::get", [&](pqxx::work& txn) {
        LinkDefault out{.peer_id = peerId};
        const auto res = txn.exec("SELECT role_id, set_by, EXTRACT(EPOCH FROM set_at)::BIGINT AS set_at "
                                  "FROM peer_vault_policy WHERE peer_id = $1",
                                  pqxx::params{peerId});
        if (res.empty()) return out;
        const auto row = res.one_row_ref();
        out.role = peerVaultRoleById(txn, peerOptionalId(row, "role_id"));
        if (!row["set_by"].is_null()) out.set_by = row["set_by"].as<uint32_t>();
        out.set_at = static_cast<std::time_t>(row["set_at"].as<int64_t>());
        return out;
    });
}

void VaultPolicy::set(const uint32_t peerId, const std::optional<uint32_t> roleId, const uint32_t setBy) {
    Transactions::exec("peer::VaultPolicy::set", [&](pqxx::work& txn) {
        txn.exec("INSERT INTO peer_vault_policy (peer_id, role_id, set_by, set_at) "
                 "VALUES ($1, NULLIF($2::integer, 0), $3, CURRENT_TIMESTAMP) "
                 "ON CONFLICT (peer_id) DO UPDATE SET role_id = EXCLUDED.role_id, set_by = EXCLUDED.set_by, "
                 "  set_at = EXCLUDED.set_at",
                 pqxx::params{peerId, roleId.value_or(0u), setBy});
    });
}

uint32_t VaultPolicy::countForRole(const uint32_t roleId) {
    return Transactions::exec("peer::VaultPolicy::countForRole", [&](pqxx::work& txn) {
        return txn.exec("SELECT count(*) FROM peer_vault_policy WHERE role_id = $1", pqxx::params{roleId})
            .one_field_ref()
            .as<uint32_t>();
    });
}

PeerStanding VaultPolicy::standing(const uint32_t peerId, const uint32_t vaultId) {
    return Transactions::exec("peer::VaultPolicy::standing", [&](pqxx::work& txn) {
        PeerStanding out;
        const auto res = txn.exec(
            "SELECT p.revoked_at IS NULL AS live, "
            "  (SELECT a.id FROM vault_role_assignments a "
            "   WHERE a.vault_id = $2 AND a.subject_type = 'peer' AND a.subject_id = p.id) AS assignment_id, "
            "  (SELECT d.role_id FROM peer_vault_policy d WHERE d.peer_id = p.id) AS default_role_id, "
            "  EXISTS (SELECT 1 FROM mirror_vault m WHERE m.vault_id = $2 AND m.peer_id = p.id AND m.role = 'core') "
            "    AS mirrored_from_here, "
            "  EXISTS (SELECT 1 FROM vault v WHERE v.id = $2 AND v.deleted_at IS NULL) AS vault_live "
            "FROM peer p WHERE p.id = $1",
            pqxx::params{peerId, vaultId});
        if (res.empty()) return out;
        const auto row = res.one_row_ref();
        out.exists = true;
        out.live = row["live"].as<bool>();
        out.mirrored_from_here = row["mirrored_from_here"].as<bool>();
        out.vault_live = row["vault_live"].as<bool>();
        if (!row["assignment_id"].is_null()) {
            const auto a = txn.exec(pqxx::prepped{"vault_role_assignment_get_by_id"},
                                    pqxx::params{row["assignment_id"].as<uint32_t>()});
            if (!a.empty())
                out.vault_role =
                    std::make_shared<vh::rbac::role::Vault>(vh::db::query::rbac::vaultRoleFromRow(a.one_row_ref()));
        }
        out.link_default = peerVaultRoleById(txn, peerOptionalId(row, "default_role_id"));
        return out;
    });
}

AccountGrant VaultPolicy::accountGrant(const uint32_t peerId, const uint32_t vaultId, const uint32_t accountId,
                                       const std::time_t accountCreated) {
    return Transactions::exec("peer::VaultPolicy::accountGrant", [&](pqxx::work& txn) {
        AccountGrant out;
        const auto res = txn.exec(
            "SELECT g.account_created, g.role_id FROM peer_vault_account_grant g "
            "JOIN peer p ON p.id = g.peer_id AND p.revoked_at IS NULL "
            "JOIN mirror_vault m ON m.vault_id = g.vault_id AND m.peer_id = g.peer_id AND m.role = 'core' "
            "JOIN vault v ON v.id = g.vault_id AND v.deleted_at IS NULL "
            "WHERE g.peer_id = $1 AND g.vault_id = $2 AND g.account_id = $3",
            pqxx::params{peerId, vaultId, accountId});
        if (res.empty()) return out;
        out.linked = true;
        const auto row = res.one_row_ref();
        out.account_created = static_cast<std::time_t>(row["account_created"].as<int64_t>());
        if (out.account_created == accountCreated)
            out.role = peerVaultRoleById(txn, peerOptionalId(row, "role_id"));
        return out;
    });
}

bool VaultPolicy::setAccountGrant(const uint32_t peerId, const uint32_t vaultId, const uint32_t accountId,
                                 const std::time_t accountCreated, const std::optional<uint32_t> roleId,
                                 const uint32_t approvedBy) {
    return Transactions::exec("peer::VaultPolicy::setAccountGrant", [&](pqxx::work& txn) {
        return txn.exec("INSERT INTO peer_vault_account_grant (peer_id, vault_id, account_id, account_created, role_id, approved_by) "
                 "SELECT $1, $2, $3, $4, $5, $6 FROM mirror_vault m "
                 "JOIN peer p ON p.id = m.peer_id AND p.revoked_at IS NULL "
                 "JOIN vault v ON v.id = m.vault_id AND v.deleted_at IS NULL "
                 "WHERE m.vault_id = $2 AND m.peer_id = $1 AND m.role = 'core' "
                 "AND NOT EXISTS (SELECT 1 FROM borrowed_vault_role WHERE role_id = $5) "
                 "ON CONFLICT (peer_id, vault_id, account_id) DO UPDATE SET "
                 "account_created = EXCLUDED.account_created, role_id = EXCLUDED.role_id, "
                 "approved_by = EXCLUDED.approved_by, approved_at = CURRENT_TIMESTAMP",
                 pqxx::params{peerId, vaultId, accountId, static_cast<int64_t>(accountCreated), roleId, approvedBy})
            .affected_rows() != 0;
    });
}

nlohmann::json VaultPolicy::exportAccountGrants(const uint32_t peerId, const uint32_t vaultId,
                                              const uint64_t knownRevision, const uint32_t afterAccount) {
    return Transactions::exec("peer::VaultPolicy::exportAccountGrants", [&](pqxx::work& txn) {
        txn.exec("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY");
        const auto rev = txn.exec("SELECT rev FROM identity_revision WHERE id = 1").one_field().as<uint64_t>();
        nlohmann::json out{{"revision", rev}};
        if ((afterAccount == 0 && rev == knownRevision) || (afterAccount != 0 && rev != knownRevision)) return out;
        constexpr std::size_t pageSize = 250;
        auto grants = nlohmann::json::array();
        auto roles = nlohmann::json::object();
        const auto rows = txn.exec(
            "SELECT g.account_id, g.account_created, r.id, r.name, r.files_permissions::bigint AS files, "
            "r.directories_permissions::bigint AS directories, r.sync_permissions::bigint AS sync, "
            "r.roles_permissions::bigint AS roles FROM peer_vault_account_grant g JOIN mirror_vault m "
            "ON m.vault_id = g.vault_id AND m.peer_id = g.peer_id AND m.role = 'core' "
            "JOIN peer p ON p.id = g.peer_id AND p.revoked_at IS NULL "
            "JOIN vault v ON v.id = g.vault_id AND v.deleted_at IS NULL "
            "LEFT JOIN vault_role r ON r.id = g.role_id "
            "WHERE g.peer_id = $1 AND g.vault_id = $2 AND g.account_id > $3 ORDER BY g.account_id LIMIT $4",
            pqxx::params{peerId, vaultId, afterAccount, pageSize + 1});
        for (const auto& row : rows) {
            if (grants.size() == pageSize) break;
            const auto id = peerOptionalId(row, "id");
            grants.push_back({{"account_id", row["account_id"].as<uint32_t>()},
                              {"account_created", row["account_created"].as<int64_t>()},
                              {"role_id", id ? nlohmann::json(*id) : nlohmann::json(nullptr)}});
            if (id)
                roles[std::to_string(*id)] = {
                    {"id", *id}, {"name", row["name"].as<std::string>()},
                    {"files", row["files"].as<uint32_t>()}, {"directories", row["directories"].as<uint32_t>()},
                    {"sync", row["sync"].as<uint32_t>()}, {"roles", row["roles"].as<uint16_t>()}};
        }
        out["grants"] = std::move(grants);
        out["roles"] = std::move(roles);
        out["more"] = static_cast<std::size_t>(rows.size()) > pageSize;
        return out;
    });
}

void VaultPolicy::importAccountGrants(const uint32_t peerId, const uint32_t vaultId, const nlohmann::json& reply) {
    if (!reply.contains("grants")) return;
    const auto rev = reply.at("revision").get<uint64_t>();
    Transactions::exec("peer::VaultPolicy::importAccountGrants", [&](pqxx::work& txn) {
        // One local role per authoritative role, including when multiple vaults refresh at once.
        if (txn.exec("SELECT id FROM peer WHERE id = $1 AND revoked_at IS NULL FOR UPDATE", pqxx::params{peerId}).empty())
            return;
        if (txn.exec("SELECT vault_id FROM mirror_vault WHERE vault_id = $1 AND peer_id = $2 "
                     "AND role = 'mirror' FOR UPDATE", pqxx::params{vaultId, peerId}).empty())
            return;
        const auto accepted = txn.exec(
            "INSERT INTO mirror_vault_account_revision (vault_id, peer_id, revision) VALUES ($1, $2, $3) "
            "ON CONFLICT (vault_id, peer_id) DO UPDATE SET revision = EXCLUDED.revision "
            "WHERE mirror_vault_account_revision.revision < EXCLUDED.revision RETURNING revision",
            pqxx::params{vaultId, peerId, rev});
        if (accepted.empty()) return;

        for (const auto& role : reply.at("roles")) {
            const auto id = role.at("id").get<uint32_t>();
            const auto name = role.at("name").get<std::string>();
            const auto files = role.at("files").get<uint32_t>();
            const auto dirs = role.at("directories").get<uint32_t>();
            const auto sync = role.at("sync").get<uint32_t>();
            const auto roleOps = role.at("roles").get<uint16_t>();
            const auto borrowed = txn.exec(
                "SELECT role_id, revision FROM borrowed_vault_role WHERE peer_id = $1 AND remote_role_id = $2",
                pqxx::params{peerId, id});
            if (borrowed.empty()) {
                const auto local = txn.exec(
                    "INSERT INTO vault_role (name, files_permissions, directories_permissions, "
                    "sync_permissions, roles_permissions) VALUES ('borrowed-' || gen_random_uuid()::text, "
                    "$1::bigint::bit(32), $2::bigint::bit(32), $3::bigint::bit(32), $4::integer::bit(16)) RETURNING id",
                    pqxx::params{files, dirs, sync, roleOps}).one_field().as<uint32_t>();
                txn.exec("INSERT INTO borrowed_vault_role (peer_id, remote_role_id, role_id, remote_name, revision) "
                         "VALUES ($1, $2, $3, $4, $5)", pqxx::params{peerId, id, local, name, rev});
            } else if (borrowed[0]["revision"].as<uint64_t>() < rev) {
                txn.exec("UPDATE vault_role SET files_permissions = $2::bigint::bit(32), "
                         "directories_permissions = $3::bigint::bit(32), sync_permissions = $4::bigint::bit(32), "
                         "roles_permissions = $5::integer::bit(16) WHERE id = $1 "
                         "AND (files_permissions, directories_permissions, sync_permissions, roles_permissions) "
                         "IS DISTINCT FROM ($2::bigint::bit(32), $3::bigint::bit(32), $4::bigint::bit(32), $5::integer::bit(16))",
                         pqxx::params{borrowed[0]["role_id"].as<uint32_t>(), files, dirs, sync, roleOps});
                txn.exec("UPDATE borrowed_vault_role SET remote_name = $3, revision = $4 "
                         "WHERE peer_id = $1 AND remote_role_id = $2", pqxx::params{peerId, id, name, rev});
            }
        }

        txn.exec(
            "WITH incoming AS (SELECT * FROM jsonb_to_recordset($3::jsonb) "
            "  AS g(account_id integer, account_created bigint, role_id integer)), "
            "removed AS (DELETE FROM mirror_vault_account_grant WHERE vault_id = $1 AND peer_id = $2 "
            "  AND account_id NOT IN (SELECT account_id FROM incoming)) "
            "INSERT INTO mirror_vault_account_grant (vault_id, peer_id, account_id, account_created, remote_role_id) "
            "SELECT $1, $2, account_id, account_created, role_id FROM incoming "
            "ON CONFLICT (vault_id, peer_id, account_id) DO UPDATE SET account_created = EXCLUDED.account_created, "
            "remote_role_id = EXCLUDED.remote_role_id WHERE "
            "(mirror_vault_account_grant.account_created, mirror_vault_account_grant.remote_role_id) "
            "IS DISTINCT FROM (EXCLUDED.account_created, EXCLUDED.remote_role_id)",
            pqxx::params{vaultId, peerId, reply.at("grants").dump()});
    });
}

uint64_t VaultPolicy::borrowedRevision(const uint32_t peerId, const uint32_t vaultId) {
    return Transactions::exec("peer::VaultPolicy::borrowedRevision", [&](pqxx::work& txn) {
        const auto rows = txn.exec("SELECT revision FROM mirror_vault_account_revision WHERE peer_id = $1 AND vault_id = $2",
                                   pqxx::params{peerId, vaultId});
        return rows.empty() ? uint64_t{} : rows.one_field().as<uint64_t>();
    });
}

std::vector<BorrowedAssignment> VaultPolicy::borrowedAssignments() {
    return Transactions::exec("peer::VaultPolicy::borrowedAssignments", [](pqxx::work& txn) {
        std::vector<BorrowedAssignment> out;
        const auto rows = txn.exec(
            "SELECT g.vault_id, g.peer_id, g.account_id, g.account_created, r.id, b.remote_name AS name, "
            "r.description, r.created_at, r.updated_at, r.files_permissions::bigint AS files_permissions, "
            "r.directories_permissions::bigint AS directories_permissions, r.sync_permissions::bigint AS sync_permissions, "
            "r.roles_permissions::bigint AS roles_permissions FROM mirror_vault_account_grant g "
            "JOIN mirror_vault m ON m.vault_id = g.vault_id AND m.peer_id = g.peer_id AND m.role = 'mirror' "
            "JOIN peer p ON p.id = g.peer_id AND p.revoked_at IS NULL "
            "LEFT JOIN borrowed_vault_role b ON b.peer_id = g.peer_id AND b.remote_role_id = g.remote_role_id "
            "LEFT JOIN vault_role r ON r.id = b.role_id ORDER BY g.vault_id, g.account_id");
        for (const auto& row : rows) {
            BorrowedAssignment grant{.vault_id = row["vault_id"].as<uint32_t>(), .peer_id = row["peer_id"].as<uint32_t>(),
                                     .account_id = row["account_id"].as<uint32_t>(),
                                     .account_created = row["account_created"].as<int64_t>()};
            if (!row["id"].is_null())
                grant.role = std::make_shared<vh::rbac::role::Vault>(vh::db::query::rbac::vaultRoleFromRow(row));
            out.push_back(std::move(grant));
        }
        return out;
    });
}

std::vector<uint32_t> VaultPolicy::vaultsGrantingRole(const uint32_t roleId) {
    return Transactions::exec("peer::VaultPolicy::vaultsGrantingRole", [&](pqxx::work& txn) {
        std::vector<uint32_t> out;
        for (const auto& row : txn.exec("SELECT DISTINCT g.vault_id FROM peer_vault_account_grant g "
                                        "JOIN mirror_vault m ON m.vault_id = g.vault_id AND m.peer_id = g.peer_id "
                                        "AND m.role = 'core' JOIN peer p ON p.id = g.peer_id AND p.revoked_at IS NULL "
                                        "WHERE g.role_id = $1",
                                        pqxx::params{roleId}))
            out.push_back(row[0].as<uint32_t>());
        return out;
    });
}

}
