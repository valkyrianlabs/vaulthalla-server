#pragma once

#include "db/Transactions.hpp"
#include "db/query/vault/Remote.hpp"
#include "runtime/Deps.hpp"
#include "vault/APIKeyManager.hpp"
#include "vault/model/APIKey.hpp"

#include <pqxx/pqxx>

#include <memory>
#include <string>

namespace vh {

// The bucket of a test vault that has one.
inline vault::model::RemoteRef remoteOf(const uint32_t vaultId) { return db::query::vault::Remote::only(vaultId); }

// The bucket of a test vault that was made without one: an API key and a bucket of its own, whatever its type.
inline vault::model::RemoteRef giveRemote(const uint32_t vaultId) {
    if (const auto remotes = db::query::vault::Remote::list(vaultId); !remotes.empty()) return remotes.front();
    const auto owner = db::Transactions::exec("test::giveRemote::owner", [&](pqxx::work& txn) {
        return txn.exec("SELECT owner_id FROM vault WHERE id = $1", pqxx::params{vaultId}).one_field_ref().as<uint32_t>();
    });
    const auto tag = std::to_string(vaultId);
    auto key = std::make_shared<vault::model::APIKey>(owner, "remote-key-" + tag, vault::model::S3Provider::AWS,
                                                      "access-" + tag, "secret-" + tag, "us-east-1",
                                                      "https://s3.example.com");
    const auto keyId = runtime::Deps::get().apiKeyManager->addAPIKey(key);
    return db::Transactions::exec("test::giveRemote", [&](pqxx::work& txn) {
        return db::query::vault::Remote::bind(txn, vaultId, keyId, "remote-bucket-" + tag, std::nullopt);
    });
}

}
