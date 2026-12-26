#pragma once

#include "db/query/vault/RemoteAhead.hpp"
#include "vault/model/RemoteRef.hpp"

#include <string>
#include <vector>

// A bucket that holds a newer state of its vault than this server remembers, written under this server's own name
// (design/sync/restored-server.md). Either this server was restored from an older backup, or another server runs with a copy
// of its database; what the bucket holds is the same in both cases. The server's own list of what it published, which a
// restored database doesn't set back (sync/vault_manifest/PublishedRoots.hpp), settles most of them: a state that is the last
// one in it is this server's, and the next pass takes it in without asking. Otherwise a person decides, once for the whole
// server (ops::vault_remote::catchUp, `vh vault remote catch-up all`, and the console). Until the state was taken in nothing
// is written to the bucket: the access gate holds it (storage/RemoteAccess.hpp). Reads go on, and local changes wait.
//
// Who finds it: storage::Remote asks the bucket once per start, before the first write, and every sync pass looks again
// (sync/vault_manifest/Service.hpp). A bucket that changes while this server only watches has another writer, and a
// decision holds for exactly the state it was made for.
namespace vh::storage::bucket_ahead {

using Row = db::query::vault::RemoteAhead::Row;
using Found = db::query::vault::RemoteAhead::Found;

// The first word of a stalled pass's reason, and the health finding's name.
inline constexpr const char* kStop = "bucket_ahead";

// Who decided, for a state this server knows as its own.
inline constexpr const char* kItself = "this server";

// Records what was found and holds the bucket. `own`: the server's list proves that it published this state, so it is
// accepted right away, unless the bucket changed while this server watched. Otherwise the operators are told: once for the
// server, however many vaults wait, and once for each bucket that changes meanwhile.
Row note(vault::model::RemoteRef remote, const Found& found, bool own = false);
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
