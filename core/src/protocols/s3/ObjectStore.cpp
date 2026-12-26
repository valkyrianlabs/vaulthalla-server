#include "mirror/start/Guard.hpp"
#include "protocols/s3/ObjectStore.hpp"

#include "config/Registry.hpp"
#include "db/Transactions.hpp"
#include "db/query/fs/File.hpp"
#include "db/query/identities/User.hpp"
#include "db/query/sync/RemoteObjectIndex.hpp"
#include "db/query/vault/Remote.hpp"
#include "fs/Filesystem.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Path.hpp"
#include "rbac/identities/User.hpp"
#include "log/Registry.hpp"
#include "mirror/access/Access.hpp"
#include "log/Redact.hpp"
#include "ops/Error.hpp"
#include "ops/S3Gateway.hpp"
#include "protocols/s3/Error.hpp"
#include "rbac/Mirrored.hpp"
#include "rbac/fs/CacheTree.hpp"
#include "rbac/fs/tree/Rules.hpp"
#include "rbac/permission/admin/S3Gateway.hpp"
#include "rbac/permission/admin/Vaults.hpp"
#include "rbac/resolver/admin/all.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "rbac/role/Vault.hpp"
#include "rbac/s3/policy/Evaluator.hpp"
#include "runtime/Deps.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/Manager.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/RemoteRangedReader.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/provider/admin/Admin.hpp"
#include "sync/model/Action.hpp"
#include "sync/model/LocalPolicy.hpp"
#include "sync/model/RemotePolicy.hpp"
#include "vault/model/Vault.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <filesystem>
#include <iomanip>
#include <openssl/md5.h>
#include "crypto/util/digest.hpp"
#include "db/Transactions.hpp"
#include "recovery/local/Versions.hpp"
#include <set>
#include <sstream>
#include <utility>

namespace vh::protocols::s3 {

namespace {
using Action = rbac::permission::vault::FilesystemAction;
using S3Action = rbac::s3::policy::S3Action;
using vh::fs::model::PathType;
using vh::fs::model::makeAbsolute;
using vh::fs::model::resolveParent;
using vh::fs::model::stripLeadingSlash;

std::string quoted(const std::string& value) {
    if (!value.empty() && value.front() == '"') return value;
    return "\"" + value + "\"";
}

std::string toHex(const unsigned char* bytes, const std::size_t n) {
    std::ostringstream out;
    for (std::size_t i = 0; i < n; ++i)
        out << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(bytes[i]);
    return out.str();
}

std::vector<uint8_t> md5Raw(const std::vector<uint8_t>& bytes) {
    const auto digest = crypto::util::EvpDigest::of(EVP_md5(), bytes.data(), bytes.size());
    return {digest.begin(), digest.end()};
}

std::string sourceMd5Hex(const fs::PlaintextSource& source) {
    crypto::util::EvpDigest md5(EVP_md5());
    fs::forEachChunk(source, [&](const std::span<const uint8_t> chunk) { md5.update(chunk.data(), chunk.size()); });
    const auto digest = md5.finish();
    return toHex(digest.data(), digest.size());
}

void removeIfExists(const std::filesystem::path& path) {
    if (path.empty()) return;
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
    if (ec)
        log::Registry::storage()->warn("[S3Gateway] Failed to remove {}: {}", log::path(path), ec.message());
}

bool shouldMaterializeRemoteObject(
    const ResolvedBucket& bucket,
    const std::shared_ptr<storage::CloudEngine>& cloud) {
    if (bucket.mode == "remote_cache") return true;
    if (bucket.mode == "remote_proxy") return false;
    if (!cloud) return false;

    try {
        const auto policy = cloud->remote_policy();
        return policy && policy->strategy == sync::model::RemotePolicy::Strategy::Cache;
    } catch (const std::exception& e) {
        log::Registry::cloud()->warn(
            "[S3Gateway] Unable to inspect remote policy for vault {}: {}",
            bucket.vault_id,
            e.what());
        return false;
    }
}

std::optional<GatewayAccessContext> accessFromAuth(const AuthContext& auth) {
    return GatewayAccessContext{
        .credential_id = auth.credential_id,
        .access_key = auth.access_key,
        .scope_mode = auth.scope_mode.empty() ? std::string{"user_access"} : auth.scope_mode,
        .credential = auth.credential,
        .enforce_budget_for_local_requests = auth.enforce_budget_for_local_requests,
        .dev_context = auth.dev_context
    };
}

ResolvedBucket resolvedFromBinding(
    const db::query::s3::BucketBinding& binding,
    std::shared_ptr<storage::Engine> engine,
    std::shared_ptr<rbac::identities::User> actor,
    std::optional<GatewayAccessContext> access) {
    return {
        .bucket_name = binding.bucket_name,
        .vault_id = binding.vault_id,
        .mode = binding.mode,
        .api_exclusive = binding.api_exclusive,
        .engine = std::move(engine),
        .actor = std::move(actor),
        .gateway_access = std::move(access)
    };
}

void requireCanCreateGatewayBucketForOwner(
    const std::shared_ptr<rbac::identities::User>& actor,
    const uint32_t ownerUserId,
    const std::string& bucket) {
    if (!actor) throw accessDenied(bucket);
    using Perm = rbac::permission::admin::VaultPermissions;
    if (!rbac::resolver::Admin::has<Perm>({
            .user = actor,
            .permission = Perm::Create,
            .target_user_id = ownerUserId
        }))
        throw accessDenied(bucket);
}

bool hasGatewayBucketManagement(const std::shared_ptr<rbac::identities::User>& actor) {
    if (!actor) return false;
    if (actor->isSuperAdmin()) return true;
    using Perm = rbac::permission::admin::S3GatewayPermissions;
    return rbac::resolver::Admin::has<Perm>({
        .user = actor,
        .permission = Perm::ManageBuckets
    });
}

S3Action s3ActionForFilesystemAction(const Action action) {
    switch (action) {
    case Action::List:
        return S3Action::ListObjects;
    case Action::Read:
    case Action::Lookup:
    case Action::Preview:
        return S3Action::GetObject;
    case Action::Delete:
        return S3Action::DeleteObject;
    case Action::Write:
    case Action::Touch:
    case Action::Overwrite:
    case Action::Rename:
    case Action::Move:
    case Action::Copy:
    case Action::Link:
        return S3Action::PutObject;
    case Action::ShareInternal:
    case Action::SharePublic:
    case Action::SharePublicValidated:
    case Action::ShareThroughServer:
        return S3Action::GetObject;
    }
    return S3Action::GetObject;
}

bool objectExistsInBucket(const ResolvedBucket& bucket, const std::filesystem::path& vaultPath) {
    if (vaultPath == std::filesystem::path{"/"}) return true;
    const auto objectKey = ObjectStore::vaultPathToKey(vaultPath);
    return db::query::s3::Gateway::getObjectState(bucket.vault_id, objectKey, ObjectStore::upstreamOf(bucket)).has_value();
}
}

std::vector<db::query::s3::BucketBinding> ObjectStore::listBuckets(const AuthContext& auth) const {
    if (!auth.user) throw accessDenied("/");
    const auto bindings = db::query::s3::Gateway::listBuckets(std::nullopt);

    std::vector<db::query::s3::BucketBinding> visible;
    visible.reserve(bindings.size());

    const auto storageManager = runtime::Deps::get().storageManager;
    if (!storageManager) return visible;

    for (const auto& binding : bindings) {
        auto engine = storageManager->getEngine(binding.vault_id);
        if (!engine) continue;

        auto bucket = resolvedFromBinding(binding, std::move(engine), auth.user, accessFromAuth(auth));
        try {
            requireS3Permission(bucket, "/", S3Action::ListBuckets);
            visible.push_back(binding);
        } catch (const S3Error& e) {
            if (e.code != "AccessDenied")
                log::Registry::runtime()->warn(
                    "[S3Gateway] Failed to evaluate bucket visibility for {}: {}",
                    binding.bucket_name,
                    e.what());
        } catch (const std::exception& e) {
            log::Registry::runtime()->warn(
                "[S3Gateway] Failed to evaluate bucket visibility for {}: {}",
                binding.bucket_name,
                e.what());
        }
    }

    return visible;
}

std::vector<db::query::s3::BucketBinding> ObjectStore::listBuckets(const std::shared_ptr<rbac::identities::User>& actor) const {
    if (!actor) throw accessDenied("/");
    const auto bindings = db::query::s3::Gateway::listBuckets(std::nullopt);
    if (actor->isSuperAdmin()) return bindings;

    std::vector<db::query::s3::BucketBinding> visible;
    visible.reserve(bindings.size());

    const auto storageManager = runtime::Deps::get().storageManager;
    if (!storageManager) return visible;

    for (const auto& binding : bindings) {
        auto engine = storageManager->getEngine(binding.vault_id);
        if (!engine) continue;

        auto bucket = resolvedFromBinding(binding, std::move(engine), actor, std::nullopt);

        try {
            requireS3Permission(bucket, "/", S3Action::ListBuckets);
            visible.push_back(binding);
        } catch (const S3Error& e) {
            if (e.code != "AccessDenied")
                log::Registry::runtime()->warn(
                    "[S3Gateway] Failed to evaluate bucket visibility for {}: {}",
                    binding.bucket_name,
                    e.what());
        } catch (const std::exception& e) {
            log::Registry::runtime()->warn(
                "[S3Gateway] Failed to evaluate bucket visibility for {}: {}",
                binding.bucket_name,
                e.what());
        }
    }

    return visible;
}

ResolvedBucket ObjectStore::resolveBucket(const std::string& bucket, const AuthContext& auth) const {
    auto out = resolveBucket(bucket, auth.user);
    out.gateway_access = accessFromAuth(auth);
    return out;
}

ResolvedBucket ObjectStore::resolveBucket(const std::string& bucket, const std::shared_ptr<rbac::identities::User>& actor) const {
    requireBucketName(bucket);
    if (!actor) throw accessDenied(bucket);

    const auto binding = db::query::s3::Gateway::resolveBucket(bucket);
    if (!binding) throw noSuchBucket(bucket);

    auto engine = runtime::Deps::get().storageManager->getEngine(binding->vault_id);
    if (!engine) throw noSuchBucket(bucket);

    return resolvedFromBinding(*binding, std::move(engine), actor, std::nullopt);
}

ResolvedBucket ObjectStore::headBucket(const std::string& bucket, const AuthContext& auth) const {
    auto out = resolveBucket(bucket, auth);
    requireS3Permission(out, "/", S3Action::HeadBucket);
    return out;
}

ResolvedBucket ObjectStore::headBucket(const std::string& bucket, const std::shared_ptr<rbac::identities::User>& actor) const {
    auto out = resolveBucket(bucket, actor);
    requireS3Permission(out, "/", S3Action::HeadBucket);
    return out;
}

ResolvedBucket ObjectStore::createBucket(
    const std::string& bucket,
    const AuthContext& auth,
    const std::string& mode,
    const uintmax_t quotaBytes,
    const std::string& locationConstraint) const {
    if (db::query::s3::Gateway::resolveBucket(bucket))
        return headBucket(bucket, auth);
    const auto access = accessFromAuth(auth);
    if (!auth.user || !auth.user->isAdmin())
        throw accessDenied(bucket);
    if (access && access->scope_mode == "vault_allowlist")
        throw accessDenied(bucket);
    if (access && access->credential_id != 0 && !hasGatewayBucketManagement(auth.user))
        throw accessDenied(bucket);

    // An upstream profile (the credential's, the server default it follows, or the one this request names) puts the
    // bucket's vault over an upstream bucket; the ops layer authorizes the principal for that as for any S3 vault.
    try {
        if (const auto profile = ops::s3_gateway::profileForCreate(
                auth.credential, {.location_constraint = locationConstraint, .signing_region = auth.signing_region})) {
            (void)ops::s3_gateway::createProfileBucket(
                auth.user, *profile, bucket,
                auth.credential_id != 0 ? std::make_optional(auth.credential_id) : std::nullopt);
            return resolveBucket(bucket, auth);
        }
    } catch (const ops::Denied& e) {
        throw S3Error{"AccessDenied", e.what(), http::status::forbidden, bucket};
    } catch (const ops::Conflict& e) {
        // The name is taken: by another account's bucket, by a bucket that holds objects, or by a vault.
        throw S3Error{"BucketAlreadyExists", e.what(), http::status::conflict, bucket};
    } catch (const ops::NeedsConfirmation& e) {
        throw S3Error{"OperationAborted", e.what(), http::status::conflict, bucket};
    } catch (const ops::Error& e) {
        throw invalidArgument(e.what(), bucket);
    } catch (const storage::s3::provider::admin::ProviderError& e) {
        // The provider failed, not the request: an S3 client retries a 503.
        throw S3Error{"ServiceUnavailable", std::string("The upstream provider did not create the bucket: ") + e.what(),
                      http::status::service_unavailable, bucket};
    }
    return createBucket(bucket, auth.user, auth.user->id, mode, quotaBytes);
}

ResolvedBucket ObjectStore::createBucket(
    const std::string& bucket,
    const std::shared_ptr<rbac::identities::User>& actor,
    const std::string& mode,
    const uintmax_t quotaBytes) const {
    if (!actor) throw accessDenied(bucket);
    return createBucket(bucket, actor, actor->id, mode, quotaBytes);
}

ResolvedBucket ObjectStore::createBucket(
    const std::string& bucket,
    const std::shared_ptr<rbac::identities::User>& actor,
    const uint32_t ownerUserId,
    const std::string& mode,
    const uintmax_t quotaBytes) const {
    requireBucketName(bucket);
    if (!actor) throw accessDenied(bucket);
    if (db::query::s3::Gateway::resolveBucket(bucket))
        return headBucket(bucket, actor);

    if (mode != "local")
        throw invalidArgument("Remote-backed buckets must be created with vh s3-gateway bucket create-remote-cache", bucket);

    requireCanCreateGatewayBucketForOwner(actor, ownerUserId, bucket);

    auto vault = std::make_shared<vault::model::Vault>();
    vault->name = bucket;
    vault->description = "S3 gateway bucket " + bucket;
    vault->owner_id = ownerUserId;
    vault->type = vault::model::VaultType::Local;
    vault->quota = quotaBytes;
    vault->is_active = true;

    auto sync = std::make_shared<sync::model::LocalPolicy>();
    sync->conflict_policy = sync::model::LocalPolicy::ConflictPolicy::KeepBoth;

    vault = runtime::Deps::get().storageManager->addVault(vault, sync);
    db::query::s3::Gateway::bindBucket({
        .vault_id = vault->id,
        .bucket_name = bucket,
        .api_exclusive = config::Registry::get().s3_gateway.default_api_exclusive,
        .mode = "local",
        .created_by = actor->id
    });
    return resolveBucket(bucket, actor);
}

namespace object_store_mirror {
// A mirrored vault's bucket is never deleted while it is mirrored (mirror/start/Guard.hpp): 409, so a client stops.
void refuseMirroredBucketOf(const uint32_t vaultId, const std::string& bucket) {
    try {
        vh::mirror::start::refuseDeletionIfMirrored(vaultId);
    } catch (const vh::ops::Refused& e) {
        throw S3Error{"InvalidBucketState", e.what(), http::status::conflict, bucket};
    }
}
}

void ObjectStore::deleteBucket(const std::string& bucket, const AuthContext& auth) const {
    auto resolved = resolveBucket(bucket, auth);
    const auto hasGatewayAdminAccess =
        resolved.gateway_access &&
        resolved.gateway_access->credential_id != 0 &&
        credentialAllowsAdmin(resolved);
    if (!hasGatewayAdminAccess) {
        requireRbacPermission(resolved, "/", Action::Delete);
        if (!credentialAllowsAdmin(resolved)) throw accessDenied(bucket);
    }
    object_store_mirror::refuseMirroredBucketOf(resolved.vault_id, bucket);
    const auto empty = bucketIsEmpty(resolved);
    if (!empty.empty)
        throw S3Error{"BucketNotEmpty", "The bucket you tried to delete is not empty", http::status::conflict, bucket};
    db::query::s3::Gateway::unbindBucket(bucket);
    if (resolved.api_exclusive)
        runtime::Deps::get().storageManager->removeVault(resolved.vault_id);
}

void ObjectStore::deleteBucket(const std::string& bucket, const std::shared_ptr<rbac::identities::User>& actor) const {
    auto resolved = resolveBucket(bucket, actor);
    requirePermission(resolved, "/", Action::Delete);
    object_store_mirror::refuseMirroredBucketOf(resolved.vault_id, bucket);
    const auto empty = bucketIsEmpty(resolved);
    if (!empty.empty)
        throw S3Error{"BucketNotEmpty", "The bucket you tried to delete is not empty", http::status::conflict, bucket};
    db::query::s3::Gateway::unbindBucket(bucket);
    if (resolved.api_exclusive)
        runtime::Deps::get().storageManager->removeVault(resolved.vault_id);
}

db::query::s3::ObjectListResult ObjectStore::listObjects(
    const ResolvedBucket& bucket,
    const db::query::s3::ObjectListParams& params) const {
    return listObjectsFromVaulthallaMetadata(bucket, params);
}

db::query::s3::ObjectListResult ObjectStore::listObjectsFromVaulthallaMetadata(
    const ResolvedBucket& bucket,
    const db::query::s3::ObjectListParams& params) const {
    auto view = viewOf(bucket);
    auto asked = params;
    asked.prefix.erase(0, asked.prefix.find_first_not_of('/'));   // a key has no leading '/'
    const auto upstream = upstreamOf(bucket);
    const auto keys = [&](const db::query::s3::ObjectListParams& wanted) {
        return db::query::s3::Gateway::listObjectStates(bucket.vault_id, wanted, upstream);
    };
    const auto under = view.under(asked.prefix);
    if (under == KeyView::Under::Nothing) return {};
    // A key only the provider has need not be a path of a vault ("open/../hidden/x"): while anything in the vault is
    // hidden from the request, such a bucket's keys are judged one by one, wherever it lists.
    using Upstream = db::query::s3::Gateway::Upstream;
    if (under == KeyView::Under::Everything &&
        (upstream == Upstream::None || view.under("") == KeyView::Under::Everything))
        return keys(asked);
    return pageOf(asked, view, keys);
}

KeyView ObjectStore::viewOf(const ResolvedBucket& bucket) {
    const auto denied = [&] { return accessDenied(bucket.engine->vaultPathToFusePath("/").string()); };
    if (!bucket.actor) throw denied();

    KeyView view;
    // The owner's rule is readdir's, and like readdir's it says nothing on a vault held here as another server's copy.
    const auto& vault = bucket.engine->vault;
    view.add(rbac::fs::cache_tree::forAccount(bucket.actor, bucket.vault_id),
             vault && vault->owner_id == bucket.actor->id && !rbac::mirrored::find(bucket.vault_id));

    if (const auto& access = bucket.gateway_access; access && !access->dev_context) {
        auto key = rbac::s3::policy::Evaluator::keyRules(bucket.actor, access->credential_id, access->scope_mode,
                                                         bucket.vault_id);
        if (key.refused) throw denied();
        if (key.role) view.add(rbac::fs::tree::judgeFor({.own = &key.role->fs}), false, key.role);
    }
    if (!view.opensRoot()) throw denied();
    return view;
}

BucketEmptyResult ObjectStore::bucketIsEmpty(const ResolvedBucket& bucket) const {
    db::query::s3::ObjectListParams params;
    params.max_keys = 1;
    const auto objects = db::query::s3::Gateway::listObjectStates(bucket.vault_id, params, upstreamOf(bucket));

    auto result = db::Transactions::exec("S3Gateway::bucketIsEmpty", [&](pqxx::work& txn) {
        const auto row = txn.exec(
            "SELECT (SELECT COUNT(*) FROM s3_gateway_object WHERE vault_id = $1), "
            "       (SELECT COUNT(*) FROM fs_entry e JOIN files f ON f.fs_entry_id = e.id "
            "         WHERE e.vault_id = $1 AND e.path <> '/'), "
            "       (SELECT COUNT(DISTINCT object_key) FROM remote_object_index WHERE vault_id = $1), "
            "       (SELECT COUNT(*) FROM files_trashed WHERE vault_id = $1 AND deleted_at IS NULL AND content_of IS NULL)",
            pqxx::params{bucket.vault_id}).one_row();
        BucketEmptyResult out;
        out.gateway_objects = row[0].as<uint64_t>();
        out.fs_entries = row[1].as<uint64_t>();
        out.remote_index_objects = row[2].as<uint64_t>();
        out.active_tombstones = row[3].as<uint64_t>();
        return out;
    });

    result.empty = objects.objects.empty() && objects.common_prefixes.empty();
    if (!result.empty) result.reasons.push_back("live gateway-visible objects exist");
    if (result.fs_entries > 0) result.reasons.push_back("live Vaulthalla filesystem entries exist");
    if (isRemoteBacked(bucket) && result.remote_index_objects > result.active_tombstones)
        result.reasons.push_back("remote object index contains live objects");
    return result;
}

bool ObjectStore::remoteIndexStale(const ResolvedBucket& bucket) const {
    if (!isRemoteBacked(bucket)) return false;

    try {
        const auto cloud = cloudEngine(bucket);
        if (!cloud) return false;
        const auto policy = cloud->remote_policy();
        const auto maxAge = policy ? policy->max_remote_index_age : std::nullopt;
        return std::ranges::any_of(cloud->remotes(), [&](const auto& remote) {
            return db::query::sync::RemoteObjectIndex::summary(remote->ref()).isStale(maxAge);
        });
    } catch (const std::exception& e) {
        log::Registry::cloud()->warn(
            "[S3Gateway] Failed to evaluate remote index freshness for vault {}: {}",
            bucket.vault_id,
            e.what());
        return false;
    }
}

db::query::s3::ObjectState ObjectStore::headObject(const ResolvedBucket& bucket, const std::string& key) const {
    const auto vaultPath = keyToVaultPath(key);
    requireS3Permission(bucket, vaultPath, S3Action::HeadObject);

    if (auto state = db::query::s3::Gateway::getObjectState(bucket.vault_id, vaultPathToKey(vaultPath), upstreamOf(bucket)))
        return *state;
    throw noSuchKey(key);
}

ObjectLookup ObjectStore::lookupObject(const ResolvedBucket& bucket, const std::string& key) const {
    const auto vaultPath = keyToVaultPath(key);
    const auto objectKey = vaultPathToKey(vaultPath);

    // Read once, then decide: the two checks and the state used to read these rows five times between them. The
    // state and the file are two reads, so a file replaced between them is read again: what is answered about an
    // object (its ETag, its metadata) is then about the generation that is opened.
    const auto upstream = upstreamOf(bucket);
    std::optional<db::query::s3::ObjectState> state;
    std::shared_ptr<fs::model::File> file;
    for (int attempt = 0; attempt < 3; ++attempt) {
        state = db::query::s3::Gateway::getObjectState(bucket.vault_id, objectKey, upstream);
        // No object, a directory marker or an object only the provider has: no file is opened for it.
        if (!state || !state->file_generation) break;
        file = db::query::fs::File::getFileByPath(bucket.vault_id, vaultPath);
        if (file && *state->file_generation == file->encryption_iv && state->size_bytes == file->size_bytes) break;
        file.reset();
        if (attempt == 2)
            throw S3Error{"ServiceUnavailable", "The object is being replaced", http::status::service_unavailable, key};
    }
    const bool exists = state.has_value();
    requireS3Permission(bucket, vaultPath, S3Action::HeadObject, exists);
    requireS3Permission(bucket, vaultPath, S3Action::GetObject, exists);

    if (!state) throw noSuchKey(key);
    return {.state = std::move(*state), .file = std::move(file)};
}

ObjectBody ObjectStore::getObject(
    const ResolvedBucket& bucket,
    const std::string& key,
    const std::optional<ByteRange> range) const {
    return getObject(bucket, key, lookupObject(bucket, key), range);
}

ObjectBody ObjectStore::getObject(
    const ResolvedBucket& bucket,
    const std::string& key,
    ObjectLookup lookup,
    const std::optional<ByteRange> range) const {
    const auto vaultPath = keyToVaultPath(key);
    ObjectBody out{
        .state = std::move(lookup.state),
        .metadata = db::query::s3::Gateway::listObjectMetadata(bucket.vault_id, vaultPathToKey(vaultPath)),
        .content = {},
        .size_bytes = 0,
        .content_range = std::nullopt
    };

    if (isDirectoryMarker(key)) {
        if (range) throw invalidRange(key);
        return out;
    }
    if (lookup.file) {
        auto body = openFileObject(bucket.engine, lookup.file, key, range);
        out.content = std::move(body.content);
        out.size_bytes = lookup.file->size_bytes;
        out.content_range = body.content_range;
        return out;
    }

    // An object only the vault's bucket has: no row, so no reader. It is downloaded and decrypted whole, in memory,
    // as it always was (the upstream request budget bounds it); reading it in pieces is a change of its own.
    // (opaque_v1: an object exists only as a file's, and every file has a row; nothing to read past the database.)
    const auto cloud = cloudEngine(bucket);
    if (!cloud || cloud->opaqueLayout()) throw noSuchKey(key);

    std::vector<uint8_t> bytes;
    {
        const storage::Remote* from = nullptr;
        std::vector<uint8_t> remotePayload;
        try {
            remotePayload = storage::readFrom(cloud->requireReadable("GET"), [&](const storage::Remote& remote) {
                from = &remote;
                return cloud->downloadToBuffer(remote, vaultPath);
            });
        } catch (const storage::ContentArchived& e) {
            throw archivedObject(e, key);
        } catch (const storage::s3::ObjectNotFound&) {
            throw noSuchKey(key);
        }
        bytes = cloud->decryptRemotePayload(*from, vaultPath, remotePayload);
    }
    if (shouldMaterializeRemoteObject(bucket, cloud)) {
        try {
            ensureParentDirectories(bucket, vaultPath);
            fs::Filesystem::createFile({
                .path = vaultPath,
                .fuse_path = bucket.engine->vaultPathToFusePath(vaultPath),
                .buffer = bytes,
                .engine = bucket.engine,
                .user = bucket.actor,
                .overwrite = true
            });
        } catch (const std::exception& e) {
            log::Registry::cloud()->warn(
                "[S3Gateway] Remote-cache materialization failed for vault {} key {}: {}",
                bucket.vault_id,
                log::path(vaultPath),
                e.what());
        }
    }

    out.size_bytes = bytes.size();
    if (range) {
        if (bytes.empty()) throw invalidRange(key);
        const auto resolved = protocols::http::range::resolve(*range, bytes.size());
        if (!resolved) throw invalidRange(key);
        bytes.erase(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(resolved->first));
        bytes.resize(static_cast<std::size_t>(resolved->length()));
        out.content_range = std::make_pair(resolved->first, resolved->last);
    }
    out.content.length = bytes.size();
    out.content.first = std::move(bytes);
    return out;
}

db::query::s3::ObjectState ObjectStore::putObject(
    const ResolvedBucket& bucket,
    const std::string& key,
    const std::vector<uint8_t>& body,
    const PutObjectOptions& options) const {
    const auto vaultPath = keyToVaultPath(key);
    requireS3Permission(bucket, vaultPath, S3Action::PutObject);

    const auto etag = options.etag_override.value_or(quoted(md5Hex(body)));
    const auto objectKey = vaultPathToKey(vaultPath);
    const auto directoryMarker = isDirectoryMarker(key);

    if (directoryMarker && !body.empty())
        throw invalidArgument("Directory marker objects must be zero-byte objects", key);

    std::shared_ptr<fs::model::File> file;
    if (!directoryMarker) {
        ensureParentDirectories(bucket, vaultPath);
        file = fs::Filesystem::createFile({
            .path = vaultPath,
            .fuse_path = bucket.engine->vaultPathToFusePath(vaultPath),
            .buffer = body,
            .engine = bucket.engine,
            .user = bucket.actor,
            .overwrite = true
        });
    }
    return recordPut(bucket, objectKey, etag, body.size(), options, file);
}

db::query::s3::ObjectState ObjectStore::putObjectFromSource(
    const ResolvedBucket& bucket,
    const std::string& key,
    const fs::PlaintextSource& source,
    const PutObjectOptions& options) const {
    const auto vaultPath = keyToVaultPath(key);
    requireS3Permission(bucket, vaultPath, S3Action::PutObject);
    const auto sourceSize = source.size;

    const auto directoryMarker = isDirectoryMarker(key);
    if (directoryMarker && sourceSize != 0)
        throw invalidArgument("Directory marker objects must be zero-byte objects", key);

    const auto etag = options.etag_override ? *options.etag_override : quoted(sourceMd5Hex(source));
    const auto objectKey = vaultPathToKey(vaultPath);

    std::shared_ptr<fs::model::File> file;
    if (!directoryMarker) {
        ensureParentDirectories(bucket, vaultPath);
        file = fs::Filesystem::createFile({
            .path = vaultPath,
            .fuse_path = bucket.engine->vaultPathToFusePath(vaultPath),
            .buffer = {},
            .source = source,
            .engine = bucket.engine,
            .user = bucket.actor,
            .overwrite = true
        });
    }
    return recordPut(bucket, objectKey, etag, sourceSize, options, file);
}

db::query::s3::ObjectState ObjectStore::recordPut(
    const ResolvedBucket& bucket,
    const std::string& objectKey,
    const std::string& etag,
    const uint64_t size,
    const PutObjectOptions& options,
    const std::shared_ptr<fs::model::File>& file) {
    // The record is of the file this PUT wrote and of no other: it names that file's generation, so a file that
    // replaces it afterwards, on any surface, is not answered with this PUT's ETag, type or metadata.
    db::query::s3::ObjectState state{
        .vault_id = bucket.vault_id,
        .object_key = objectKey,
        .etag = etag,
        .size_bytes = size,
        .content_type = options.content_type.empty() ? std::make_optional<std::string>("application/octet-stream") : std::make_optional(options.content_type),
        .storage_class = options.storage_class,
        .last_modified = std::time(nullptr),
        .multipart = options.multipart,
        .part_count = options.part_count,
        .file_generation = file ? std::make_optional(file->encryption_iv) : std::nullopt
    };
    db::query::s3::Gateway::upsertObject(state);
    db::query::s3::Gateway::upsertObjectMetadata(bucket.vault_id, objectKey, lowerMetadata(options.metadata));
    // What the bucket holds now, which is this PUT unless another write has already replaced it.
    if (auto current = db::query::s3::Gateway::getObjectState(bucket.vault_id, objectKey, upstreamOf(bucket)))
        if (!file || current->file_generation == state.file_generation) return *current;
    return state;
}

db::query::s3::ObjectState ObjectStore::copyObject(
    const ResolvedBucket& sourceBucket,
    const std::string& sourceKey,
    const ResolvedBucket& destBucket,
    const std::string& destKey,
    const PutObjectOptions& options) const {
    auto source = getObject(sourceBucket, sourceKey);
    auto putOptions = options;

    if (putOptions.metadata_directive == MetadataDirective::Copy) {
        putOptions.metadata = source.metadata;
        putOptions.content_type = source.state.content_type.value_or("application/octet-stream");
        if (!putOptions.storage_class) putOptions.storage_class = source.state.storage_class;
    } else if (!putOptions.content_type_explicit) {
        putOptions.content_type = "application/octet-stream";
    }

    return putObject(destBucket, destKey, source.bytes(), putOptions);
}

void ObjectStore::deleteObject(const ResolvedBucket& bucket, const std::string& key) const {
    const auto vaultPath = keyToVaultPath(key);
    requireS3Permission(bucket, vaultPath, S3Action::DeleteObject);
    const auto objectKey = vaultPathToKey(vaultPath);

    const auto knownState = db::query::s3::Gateway::getObjectState(bucket.vault_id, objectKey, upstreamOf(bucket));
    const auto file = db::query::fs::File::getFileByPath(bucket.vault_id, vaultPath);
    std::optional<ino_t> oldInode;
    uint32_t oldId = 0;
    if (file) {
        oldInode = file->inode;
        oldId = file->id;
        bucket.engine->remove(vaultPath, bucket.actor->id, {}, true);
    } else if (isRemoteBacked(bucket) && knownState) {
        db::query::fs::File::markRemoteFileAsTrashed(
            bucket.actor->id,
            bucket.vault_id,
            vaultPath,
            knownState->size_bytes);
    }

    db::query::s3::Gateway::deleteObjectMetadata(bucket.vault_id, objectKey);
    db::query::s3::Gateway::deleteObjectState(bucket.vault_id, objectKey);

    if (const auto& cache = runtime::Deps::get().fsCache) {
        const auto fusePath = bucket.engine->vaultPathToFusePath(vaultPath);
        cache->evictPath(fusePath);
        if (oldInode) cache->evictIno(*oldInode);
        if (oldId) cache->evictId(oldId);
    }
}

std::vector<std::pair<std::string, std::optional<std::string>>> ObjectStore::deleteObjects(
    const ResolvedBucket& bucket,
    const std::vector<std::string>& keys) const {
    std::vector<std::pair<std::string, std::optional<std::string>>> out;
    out.reserve(keys.size());
    for (const auto& key : keys) {
        try {
            deleteObject(bucket, key);
            out.emplace_back(key, std::nullopt);
        } catch (const S3Error& e) {
            out.emplace_back(key, e.code + ": " + e.what());
        } catch (const std::exception& e) {
            out.emplace_back(key, std::string("InternalError: ") + e.what());
        }
    }
    return out;
}

std::filesystem::path ObjectStore::keyToVaultPath(const std::string& key) {
    if (key.empty()) throw invalidArgument("Object key must not be empty");
    if (key.find('\0') != std::string::npos) throw invalidArgument("Object key must not contain NUL");

    for (const auto& part : std::filesystem::path(key)) {
        if (part == "..")
            throw invalidArgument("Object key escapes the bucket");
    }

    std::filesystem::path raw = std::filesystem::path("/") / key;
    const auto normalized = raw.lexically_normal();
    const auto normalizedStr = normalized.string();
    if (normalizedStr == "/" || normalizedStr.starts_with("/../") || normalizedStr.contains("/../") ||
        normalizedStr.ends_with("/.."))
        throw invalidArgument("Object key escapes the bucket");
    return makeAbsolute(normalized);
}

std::string ObjectStore::vaultPathToKey(const std::filesystem::path& path) {
    auto out = stripLeadingSlash(path).generic_string();
    if (out == "/") return {};
    return out;
}

std::string ObjectStore::md5Hex(const std::vector<uint8_t>& bytes) {
    const auto digest = md5Raw(bytes);
    return toHex(digest.data(), digest.size());
}

std::string ObjectStore::multipartEtag(const std::vector<std::vector<uint8_t>>& partMd5s) {
    std::vector<uint8_t> concat;
    concat.reserve(partMd5s.size() * MD5_DIGEST_LENGTH);
    for (const auto& md5 : partMd5s) concat.insert(concat.end(), md5.begin(), md5.end());
    return quoted(md5Hex(concat) + "-" + std::to_string(partMd5s.size()));
}

void ObjectStore::purgeLocalObjectState(
    const std::shared_ptr<storage::Engine>& engine,
    const std::filesystem::path& vaultPath,
    const uint32_t actorUserId) const {
    if (!engine) return;
    const auto fusePath = engine->vaultPathToFusePath(vaultPath);
    const auto file = db::query::fs::File::getFileByPath(engine->vault->id, vaultPath);
    std::optional<ino_t> oldInode;
    uint32_t oldId = 0;
    std::filesystem::path oldBacking;

    if (file) {
        oldInode = file->inode;
        oldId = file->id;
        oldBacking = file->backing_path;
        // Local versioning keeps the purged object's last generation (the backing file goes after the commit), under
        // the file's content lock with the row re-read, so a concurrent seal/overwrite can't be linked under the old IV.
        std::scoped_lock contentLock(vh::fs::Filesystem::contentWriteMutex(file->id));
        const auto current = db::query::fs::File::getFileById(file->id);
        auto kept = current ? recovery::local::versions::retain(*engine, *current, recovery::local::Reason::Delete,
                                                                {.actor = actorUserId})
                            : recovery::local::versions::Pending{};
        db::Transactions::exec("ObjectStore::purgeLocalObjectState", [&](pqxx::work& txn) {
            kept.attach(txn);
            db::query::fs::File::deleteFile(txn, actorUserId, file);
        });
        kept.committed();
    }

    if (const auto& cache = runtime::Deps::get().fsCache) {
        cache->evictPath(fusePath);
        if (oldInode) cache->evictIno(*oldInode);
        if (oldId) cache->evictId(oldId);
        // The folder stays (#168); the totals listings read from the cache follow the delete.
        if (file && file->parent_id) cache->refreshDirStats(static_cast<unsigned int>(*file->parent_id));
    }

    if (file) {
        engine->purgeDerivedArtifacts(oldId);
        removeIfExists(oldBacking);
    }
}

void ObjectStore::requireObjectPermission(
    const ResolvedBucket& bucket,
    const std::string& key,
    const rbac::permission::vault::FilesystemAction action) const {
    requirePermission(bucket, keyToVaultPath(key), action);
}

void ObjectStore::requireS3Permission(
    const ResolvedBucket& bucket,
    const AuthContext&,
    const rbac::s3::policy::S3Action action,
    const std::string& key) const {
    requireS3Permission(bucket, key.empty() ? std::filesystem::path{"/"} : keyToVaultPath(key), action);
}

void ObjectStore::requireBucketPermission(
    const ResolvedBucket& bucket,
    const rbac::permission::vault::FilesystemAction action) const {
    requirePermission(bucket, "/", action);
}

void ObjectStore::requireBucketRbacPermission(
    const ResolvedBucket& bucket,
    const rbac::permission::vault::FilesystemAction action) const {
    requireRbacPermission(bucket, "/", action);
}

void ObjectStore::requireBucketName(const std::string& bucket) {
    try {
        vault::model::requireValidS3Name(bucket);
    } catch (const std::exception&) {
        throw invalidArgument("Invalid bucket name", bucket);
    }
}

void ObjectStore::requireRbacPermission(
    const ResolvedBucket& bucket,
    const std::filesystem::path& vaultPath,
    const rbac::permission::vault::FilesystemAction action) {
    if (!bucket.actor) throw accessDenied(bucket.bucket_name);
    const auto fusePath = bucket.engine->vaultPathToFusePath(makeAbsolute(vaultPath));
    // The resolver answers a super admin at once, except on a vault held here as another server's copy, where only
    // its core's grant applies (rbac/Mirrored.hpp).
    if (!rbac::resolver::Vault::has<rbac::permission::vault::FilesystemAction>({
            .user = bucket.actor,
            .permission = action,
            .vault_id = bucket.vault_id,
            .path = fusePath
        }))
        throw accessDenied(fusePath.string());
}

void ObjectStore::requirePermission(
    const ResolvedBucket& bucket,
    const std::filesystem::path& vaultPath,
    const rbac::permission::vault::FilesystemAction action) {
    requireS3Permission(bucket, vaultPath, s3ActionForFilesystemAction(action));
}

void ObjectStore::requireS3Permission(
    const ResolvedBucket& bucket,
    const std::filesystem::path& vaultPath,
    const rbac::s3::policy::S3Action action) {
    requireS3Permission(bucket, vaultPath, action, objectExistsInBucket(bucket, makeAbsolute(vaultPath)));
}

void ObjectStore::requireS3Permission(
    const ResolvedBucket& bucket,
    const std::filesystem::path& vaultPath,
    const rbac::s3::policy::S3Action action,
    const bool objectExists) {
    const auto fusePath = bucket.engine->vaultPathToFusePath(makeAbsolute(vaultPath));
    const auto absoluteVaultPath = makeAbsolute(vaultPath);
    const auto isDirectory = absoluteVaultPath == std::filesystem::path{"/"} || isDirectoryMarker(vaultPath.generic_string());

    if (!bucket.gateway_access) {
        const auto fsAction = rbac::s3::policy::Evaluator::filesystemActionFor(action, objectExists, isDirectory);
        if (!fsAction) throw accessDenied(fusePath.string());
        requireRbacPermission(bucket, vaultPath, *fsAction);
        requireS3Writable(bucket, action);
        return;
    }

    const auto decision = rbac::s3::policy::Evaluator::evaluate({
        .principal = bucket.actor,
        .credential_id = bucket.gateway_access->dev_context ? 0u : bucket.gateway_access->credential_id,
        .scope_mode = bucket.gateway_access->scope_mode,
        .vault_id = bucket.vault_id,
        .vault_path = absoluteVaultPath,
        .fuse_path = fusePath,
        .action = action,
        .object_exists = objectExists,
        .is_directory_marker = isDirectory,
        .target_user_id = std::nullopt
    });
    if (!decision.allowed) throw accessDenied(fusePath.string());
    requireS3Writable(bucket, action);
}

// The server mirror's gate (mirror/access/Access.hpp): a vault held here as another server's copy takes no write
// through the gateway, from anyone (a super admin included), after the permission check so nothing is revealed to a
// caller without access. 503 ServiceUnavailable, so clients back off and retry (design/peers/mirror.md "The gate").
void ObjectStore::requireS3Writable(const ResolvedBucket& bucket, const rbac::s3::policy::S3Action action) {
    using A = rbac::s3::policy::S3Action;
    switch (action) {
    case A::PutObject:
    case A::DeleteObject:
    case A::DeleteObjects:
    case A::CopyObjectDestination:
    case A::CreateMultipartUpload:
    case A::UploadPart:
    case A::CompleteMultipartUpload:
        break;
    default:
        return;
    }
    if (const auto why = vh::mirror::access::refusalReason(bucket.vault_id))
        throw S3Error{"ServiceUnavailable", vh::mirror::access::sentence(*why) + " (" + *why + ")",
                      http::status::service_unavailable, bucket.bucket_name};
}

bool ObjectStore::credentialAllows(
    const AuthContext& auth,
    const uint32_t vaultId,
    const rbac::permission::vault::FilesystemAction action) {
    const auto access = accessFromAuth(auth);
    return access && credentialAllows(*access, auth.user, vaultId, action);
}

bool ObjectStore::credentialAllows(
    const GatewayAccessContext& access,
    const std::shared_ptr<rbac::identities::User>& principal,
    const uint32_t vaultId,
    const rbac::permission::vault::FilesystemAction action) {
    if (access.dev_context || access.credential_id == 0) return true;
    if (!principal || vaultId == 0) return false;
    const auto decision = rbac::s3::policy::Evaluator::evaluate({
        .principal = principal,
        .credential_id = access.credential_id,
        .scope_mode = access.scope_mode,
        .vault_id = vaultId,
        .vault_path = std::filesystem::path{"/"},
        .fuse_path = std::filesystem::path{"/"},
        .action = s3ActionForFilesystemAction(action),
        .object_exists = true,
        .is_directory_marker = true,
        .target_user_id = std::nullopt
    });
    return decision.allowed;
}

bool ObjectStore::credentialAllowsAdmin(const ResolvedBucket& bucket) {
    if (!bucket.gateway_access) return true;
    const auto& access = *bucket.gateway_access;
    if (access.dev_context || access.credential_id == 0) return true;
    if (!bucket.engine) return false;
    const auto fusePath = bucket.engine->vaultPathToFusePath(std::filesystem::path{"/"});
    const auto decision = rbac::s3::policy::Evaluator::evaluate({
        .principal = bucket.actor,
        .credential_id = access.credential_id,
        .scope_mode = access.scope_mode,
        .vault_id = bucket.vault_id,
        .vault_path = std::filesystem::path{"/"},
        .fuse_path = fusePath,
        .action = S3Action::DeleteObject,
        .object_exists = true,
        .is_directory_marker = true,
        .target_user_id = std::nullopt
    });
    return decision.allowed;
}

bool ObjectStore::isRemoteBacked(const ResolvedBucket& bucket) {
    return bucket.mode == "remote_cache" || bucket.mode == "remote_proxy" ||
           (bucket.engine && bucket.engine->type() == storage::StorageType::Cloud);
}

db::query::s3::Gateway::Upstream ObjectStore::upstreamOf(const ResolvedBucket& bucket) {
    // Only where the provider's keys are paths. An opaque_v1 vault's are object names (o/<uid>) and its own metadata
    // (.vaulthalla/...): no key of those is a client's to see, and every object there is a file's. The query leaves
    // such a vault out by itself (s3.storage_layout), whatever is asked here.
    if (const auto cloud = cloudEngine(bucket); cloud && cloud->opaqueLayout())
        return db::query::s3::Gateway::Upstream::None;
    return isRemoteBacked(bucket) ? db::query::s3::Gateway::Upstream::ByPath : db::query::s3::Gateway::Upstream::None;
}

std::size_t ObjectContent::read(const uint64_t done, const std::span<uint8_t> out) const {
    if (done >= length || out.empty()) return 0;
    if (done < first.size()) {
        const auto n = std::min<std::size_t>(out.size(), first.size() - static_cast<std::size_t>(done));
        std::copy_n(first.begin() + static_cast<std::ptrdiff_t>(done), n, out.begin());
        return n;
    }
    if (!reader) throw storage::IntegrityError("Object content is shorter than its metadata");
    const auto want = static_cast<std::size_t>(std::min<uint64_t>(out.size(), length - done));
    const auto got = reader->read(offset + done, out.first(want));
    if (got == 0) throw storage::IntegrityError("Object content is shorter than its metadata");
    // A whole object: its last bytes leave only once the reader vouches for all of them.
    if (done + got == length && offset == 0 && length == reader->size()) reader->requireAuthenticated();
    return got;
}

std::vector<uint8_t> ObjectContent::bytes() const {
    std::vector<uint8_t> out(static_cast<std::size_t>(length));
    uint64_t done = 0;
    while (done < length)
        done += read(done, std::span<uint8_t>(out).subspan(static_cast<std::size_t>(done)));
    return out;
}

FileObjectBody ObjectStore::openFileObject(
    const std::shared_ptr<storage::Engine>& engine,
    const std::shared_ptr<fs::model::File>& file,
    const std::string& key,
    const std::optional<ByteRange> range) {
    if (!engine || !file) throw noSuchKey(key);

    FileObjectBody body;
    const auto size = file->size_bytes;
    try {
        uint64_t offset = 0;
        uint64_t length = size;
        if (range) {
            if (size == 0) throw invalidRange(key);
            const auto resolved = protocols::http::range::resolve(*range, size);
            if (!resolved) throw invalidRange(key);
            offset = resolved->first;
            length = resolved->length();
            body.content_range = std::make_pair(resolved->first, resolved->last);
        }
        if (length == 0) return body;

        auto& content = body.content;
        // A whole object in the format older versions stored is authenticated before its first byte leaves, as it was
        // when it was read into memory first (a range of one follows preview.media.integrity, as before). The current
        // format authenticates every chunk as it is read, so the policy changes nothing for it.
        content.reader = engine->openPlaintextReader(
            file, {.integrity = range ? storage::IntegrityPolicy::FromConfig : storage::IntegrityPolicy::Strict});
        content.offset = offset;
        content.length = length;
        content.reads_upstream = dynamic_cast<const storage::RemoteRangedReader*>(content.reader.get()) != nullptr;

        // The leading bytes now: a file that can't be read is refused with a status, before any header is sent.
        std::vector<uint8_t> first(static_cast<std::size_t>(std::min<uint64_t>(length, ObjectContent::kFirstBytes)));
        std::size_t done = 0;
        while (done < first.size()) {
            const auto got = content.reader->read(offset + done, std::span<uint8_t>(first).subspan(done));
            if (got == 0) throw storage::IntegrityError("Object content is shorter than its metadata: " + key);
            done += got;
        }
        if (first.size() == length && offset == 0 && length == content.reader->size())
            content.reader->requireAuthenticated();
        content.first = std::move(first);
        return body;
    } catch (const storage::ContentArchived& e) {
        throw archivedObject(e, key);
    } catch (const storage::ContentUnavailable& e) {
        throw S3Error{"ServiceUnavailable", e.what(), http::status::service_unavailable, key};
    }
}

bool ObjectStore::isDirectoryMarker(const std::string& key) {
    return !key.empty() && key.back() == '/';
}

std::shared_ptr<storage::CloudEngine> ObjectStore::cloudEngine(const ResolvedBucket& bucket) {
    return std::dynamic_pointer_cast<storage::CloudEngine>(bucket.engine);
}

std::map<std::string, std::string> ObjectStore::lowerMetadata(const std::map<std::string, std::string>& metadata) {
    std::map<std::string, std::string> out;
    for (const auto& item : metadata) {
        auto key = item.first;
        std::ranges::transform(key, key.begin(), [](const unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        out[std::move(key)] = item.second;
    }
    return out;
}

void ObjectStore::ensureParentDirectories(const ResolvedBucket& bucket, const std::filesystem::path& vaultPath) const {
    const auto parent = resolveParent(vaultPath);
    if (parent == "/" || parent.empty()) return;
    const auto err = fs::Filesystem::mkdir({
        .path = bucket.engine->vaultPathToFusePath(parent),
        .engine = bucket.engine,
        .user = bucket.actor
    });
    if (err && err != -EEXIST)
        throw std::runtime_error("Failed to create object parent directories");
}

} // namespace vh::protocols::s3
