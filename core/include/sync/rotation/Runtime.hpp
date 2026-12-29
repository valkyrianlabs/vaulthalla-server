#pragma once

#include "sync/rotation/Rotation.hpp"
#include "storage/Fwd.hpp"

#include <functional>
#include <memory>
#include <vector>

namespace vh::sync::rotation {

// The daemon's seams for the rotation protocol: the vault's EncryptionManager, compare-and-set on the files table,
// the fs cache (so FUSE decrypts with the committed IV), FUSE working copies (busy files are deferred) and, for
// cloud vaults, the cloud engine (objects carry their own IV/version as metadata).
[[nodiscard]] Deps runtimeDeps(const std::shared_ptr<storage::Engine>& engine);

// Before a file's local copy goes to a bucket that names objects by uid: a copy whose header names another file (an upload
// in parts and some restores stored them that way before 1.44.2) is sealed again under the file's own uid, in place, and
// `file` then describes it. True when that happened. A copy that doesn't authenticate as the file's row says is left to
// whoever reads it next to refuse.
bool sealUnderOwnUid(const std::shared_ptr<storage::Engine>& engine, const FileSP& file);

// The pass a sync pass runs for the vault (sync::Local): sidecar recovery, the files on an older key version, the
// remote index for a cloud vault, the buckets that still use an older key when there are several, finish, and `resealed`
// telling the journal's observer that the vault's ciphertext was re-sealed (db::query::fs::ChangeLog::notifyResealed;
// rotation is not journaled). `rotateAll`: the daemon's runs the files on the sync pool; tests run them inline.
[[nodiscard]] PassDeps passDeps(const std::shared_ptr<storage::Engine>& engine, std::shared_ptr<const Deps> deps,
                                std::function<BatchResult(const std::vector<FileSP>&)> rotateAll);

// Resolves every `*.vh-rotate` sidecar under the vault's backing tree against the files table. Run at the start of
// every rotation pass and once per vault per daemon start.
RecoveryReport recoverVault(const std::shared_ptr<storage::Engine>& engine, const Deps& deps);

// Cloud vaults that encrypt upstream, in the older layouts (an opaque_v1 upload records its own row): remote-index
// entries still recording an older key version for an object that rotation re-encrypted (same content hash as its files
// row, row on keyVersion) are updated to the row's IV and version, and the manifest is republished. Without this a later
// index-only download would copy the stale IV back into the files row. Throws when the manifest could not be published.
void reconcileRemoteIndex(const std::shared_ptr<storage::Engine>& engine, unsigned int keyVersion);

}
