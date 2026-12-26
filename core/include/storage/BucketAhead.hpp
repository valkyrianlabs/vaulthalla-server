#pragma once

#include "db/query/vault/RemoteAhead.hpp"
#include "vault/model/RemoteRef.hpp"

#include <string>
#include <vector>

// A bucket that holds a newer state of its vault than this server remembers, written under this server's own name
// (design/sync/restored-server.md). Either this server was restored from an older backup, or another server runs with a copy
// of its database; what the bucket holds is the same in both cases, so a person decides (ops::vault_remote::catchUp,
// `vh vault remote catch-up`). Until then nothing is written to the bucket: the access gate holds it (storage/
// RemoteAccess.hpp). Reads go on, and local changes wait.
//
// Who finds it: storage::Remote asks the bucket once per start, before the first write, and every sync pass looks again
// (sync/vault_manifest/Service.hpp). A bucket that changes while this server only watches has another writer, and a
// decision holds for exactly the state it was made for.
namespace vh::storage::bucket_ahead {

using Row = db::query::vault::RemoteAhead::Row;
using Found = db::query::vault::RemoteAhead::Found;

// The first word of a stalled pass's reason, and the health finding's name.
inline constexpr const char* kStop = "bucket_ahead";

// Records what was found, holds the bucket, and tells the operators the first time and when it first changes.
Row note(vault::model::RemoteRef remote, const Found& found);
// The bucket holds nothing newer any more: its writes go on. Harmless when nothing waited.
void settleWaiting(vault::model::RemoteRef remote);
// The bucket's state was taken in, and its writes go on. Until a pass finds nothing left open (merged), a file changed on
// both sides is a conflict for a person whatever the vault's policy says: the backup's edit must not silently replace
// what was newer in the bucket, nor the reverse.
void taken(vault::model::RemoteRef remote);
[[nodiscard]] bool merging(vault::model::RemoteRef remote);
void merged(vault::model::RemoteRef remote);
// Holds a bucket that waited when the server stopped (an engine is built).
void refresh(vault::model::RemoteRef remote);

// What was found and what to do, for people.
[[nodiscard]] std::string message(const Row& row);

}
