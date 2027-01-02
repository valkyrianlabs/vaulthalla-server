#include "diag/Catalog.hpp"

#include <algorithm>
#include <array>

namespace vh::diag {

namespace {

// docs/admin/failure-codes.md has a heading for each of these.
constexpr std::string_view kDocsBucket = "the-buckets-answers";
constexpr std::string_view kDocsSignIn = "aws-sign-in";
constexpr std::string_view kDocsNetwork = "the-network";
constexpr std::string_view kDocsServer = "this-servers-disk-and-database";
constexpr std::string_view kDocsContent = "content-and-keys";
constexpr std::string_view kDocsLimits = "limits-and-rules";
constexpr std::string_view kDocsManifest = "the-encrypted-index";
constexpr std::string_view kDocsFiles = "moves-copies-and-uploads";
constexpr std::string_view kDocsOther = "everything-else";

// In the order of Code, which a static_assert holds it to. New ones go to the end.
constexpr auto kCatalog = std::to_array<CodeEntry>({
    {Code::Unknown, "unknown", "Something failed that Vaulthalla has no name for yet.", Cause::Unknown, false, kDocsOther},

    {Code::S3AccessDenied, "s3.access_denied", "The bucket refused access.", Cause::Permission, false, kDocsBucket},
    {Code::S3BadCredentials, "s3.bad_credentials", "The provider doesn't accept the vault's API key.", Cause::Credentials, false, kDocsBucket},
    {Code::S3ExpiredCredentials, "s3.expired_credentials", "The provider says the sign-in has expired.", Cause::Credentials, true, kDocsBucket},
    {Code::S3ClockSkew, "s3.clock_skew", "This server's clock is too far from the provider's.", Cause::DeploymentDependency, false, kDocsBucket},
    {Code::S3WrongRegion, "s3.wrong_region", "The bucket is in another region, or behind another address, than the API key says.", Cause::Configuration, false, kDocsBucket},
    {Code::S3NoSuchBucket, "s3.no_such_bucket", "The bucket doesn't exist.", Cause::Configuration, false, kDocsBucket},
    {Code::S3NoSuchKey, "s3.no_such_key", "An object that should be in the bucket isn't there.", Cause::Integrity, true, kDocsBucket},
    {Code::S3Changed, "s3.changed", "An object in the bucket changed meanwhile.", Cause::DeploymentDependency, true, kDocsBucket},
    {Code::S3Archived, "s3.archived", "An object is in an archive class and has to be restored first.", Cause::UserAction, false, kDocsBucket},
    {Code::S3SlowDown, "s3.slow_down", "The provider asked for fewer requests.", Cause::ProviderLimit, true, kDocsBucket},
    {Code::S3QuotaExceeded, "s3.quota_exceeded", "The account with the provider has reached a limit.", Cause::ProviderLimit, false, kDocsBucket},
    {Code::S3TooLarge, "s3.too_large", "The provider doesn't take an object of this size.", Cause::ProviderLimit, false, kDocsBucket},
    {Code::S3Unavailable, "s3.unavailable", "The provider had an error of its own.", Cause::ProviderOutage, true, kDocsBucket},
    {Code::S3RequestTimeout, "s3.request_timeout", "The provider gave up waiting for the rest of a request.", Cause::Network, true, kDocsBucket},
    {Code::S3Unsupported, "s3.unsupported", "The provider doesn't support something that Vaulthalla needs.", Cause::DeploymentDependency, false, kDocsBucket},
    {Code::S3Rejected, "s3.rejected", "The provider rejected a request.", Cause::Unknown, false, kDocsBucket},
    {Code::S3BadAnswer, "s3.bad_answer", "The provider's answer made no sense.", Cause::ProviderOutage, true, kDocsBucket},

    {Code::AwsSignInRefused, "aws.sign_in_refused", "AWS refused the sign-in by certificate.", Cause::Credentials, false, kDocsSignIn},
    {Code::AwsSignInUnreachable, "aws.sign_in_unreachable", "AWS didn't answer the sign-in by certificate.", Cause::Network, true, kDocsSignIn},
    {Code::AwsCertificate, "aws.certificate", "This server has no usable certificate for AWS.", Cause::Credentials, false, kDocsSignIn},

    {Code::NetDns, "net.dns", "The provider's address couldn't be looked up.", Cause::Network, true, kDocsNetwork},
    {Code::NetConnect, "net.connect", "No connection to the provider could be made.", Cause::Network, true, kDocsNetwork},
    {Code::NetTimeout, "net.timeout", "The provider didn't answer in time.", Cause::Network, true, kDocsNetwork},
    {Code::NetLost, "net.lost", "The connection to the provider was lost.", Cause::Network, true, kDocsNetwork},
    {Code::NetTls, "net.tls", "No secure connection to the provider could be made.", Cause::Network, true, kDocsNetwork},
    {Code::NetCertificate, "net.certificate", "The provider's certificate isn't trusted here.", Cause::DeploymentDependency, false, kDocsNetwork},
    {Code::NetFailed, "net.failed", "A request to the provider didn't go through.", Cause::Network, true, kDocsNetwork},

    {Code::DiskFull, "disk.full", "There isn't enough space on this server's disk or in the vault's quota.", Cause::Disk, false, kDocsServer},
    {Code::DiskPermission, "disk.permission", "This server may not use one of its own files.", Cause::Disk, false, kDocsServer},
    {Code::DiskReadOnly, "disk.read_only", "This server's disk is read-only.", Cause::Disk, false, kDocsServer},
    {Code::DiskMissing, "disk.missing", "A file that should be on this server's disk isn't there.", Cause::Disk, false, kDocsServer},
    {Code::DiskIo, "disk.io", "This server's disk reported an error.", Cause::Disk, false, kDocsServer},
    {Code::DiskFailed, "disk.failed", "A file on this server's disk couldn't be used.", Cause::Disk, false, kDocsServer},
    {Code::SystemResources, "system.resources", "This server ran out of memory or open files.", Cause::DeploymentDependency, true, kDocsServer},
    {Code::DbUnavailable, "db.unavailable", "This server couldn't reach its database.", Cause::Database, true, kDocsServer},
    {Code::DbBusy, "db.busy", "The database had no connection or memory to spare.", Cause::Database, true, kDocsServer},
    {Code::DbConflict, "db.conflict", "Two changes got in each other's way in the database.", Cause::Database, true, kDocsServer},
    {Code::DbFull, "db.full", "The database's disk is full.", Cause::Database, false, kDocsServer},
    {Code::DbFailed, "db.failed", "The database refused a change.", Cause::Database, false, kDocsServer},

    {Code::IntegrityMismatch, "integrity.mismatch", "Content isn't what it should be, and wasn't used.", Cause::Integrity, false, kDocsContent},
    {Code::KeyMissing, "key.missing", "This server doesn't have the vault's key that is needed.", Cause::Configuration, false, kDocsContent},
    {Code::ContentUnavailable, "content.unavailable", "Content isn't on this server and couldn't be fetched.", Cause::Unknown, true, kDocsContent},
    {Code::ContentChanged, "content.changed", "A file was changed or in use meanwhile.", Cause::UserAction, true, kDocsContent},

    {Code::BudgetRequests, "budget.requests", "The vault's limit of requests in one run was reached.", Cause::Configuration, true, kDocsLimits},
    {Code::BudgetPrice, "budget.price", "A budget for storage costs doesn't allow it.", Cause::Configuration, false, kDocsLimits},
    {Code::BucketRestricted, "bucket.restricted", "The bucket is paused or read-only.", Cause::Configuration, false, kDocsLimits},
    {Code::BucketProtected, "bucket.protected", "The bucket is protected on this server, and nothing may be changed in it.", Cause::Configuration, false, kDocsLimits},
    {Code::BucketReplaced, "bucket.replaced", "The bucket isn't the one this vault knew.", Cause::UserAction, false, kDocsLimits},
    {Code::BucketUnverified, "bucket.unverified", "It couldn't be told whether the bucket is this vault's.", Cause::UserAction, false, kDocsLimits},
    {Code::BucketAhead, "bucket.ahead", "The bucket holds a newer state than this server remembers.", Cause::UserAction, false, kDocsLimits},

    {Code::ManifestRefused, "manifest.refused", "The vault's index in the bucket doesn't follow from what this server knew of it.", Cause::Integrity, false, kDocsManifest},
    {Code::ManifestConflict, "manifest.conflict", "Another server wrote the vault's index at the same time.", Cause::DeploymentDependency, true, kDocsManifest},
    {Code::ManifestUnsettled, "manifest.unsettled", "It isn't certain that the vault's index arrived in the bucket.", Cause::Network, true, kDocsManifest},
    {Code::ManifestIncomplete, "manifest.incomplete", "The vault's index in the bucket couldn't be read completely.", Cause::Integrity, true, kDocsManifest},
    {Code::ManifestStopped, "manifest.stopped", "What another server wrote to the bucket couldn't be taken over yet.", Cause::DeploymentDependency, true, kDocsManifest},
    {Code::ServerOutdated, "server.outdated", "Another server of this vault needs this one to be upgraded.", Cause::Configuration, false, kDocsManifest},
    {Code::IndexStale, "index.stale", "What is known of the bucket is older than it may be.", Cause::Configuration, true, kDocsLimits},
    {Code::ConfigUnsupported, "config.unsupported", "The vault's settings ask for something that doesn't work together.", Cause::Configuration, false, kDocsLimits},
    {Code::FilesNeedDecision, "files.need_decision", "Files wait for a decision.", Cause::UserAction, false, kDocsLimits},

    {Code::FsExists, "fs.exists", "Something with this name is there already.", Cause::UserAction, false, kDocsFiles},
    {Code::FsNotFound, "fs.not_found", "The source or the target folder is gone.", Cause::UserAction, false, kDocsFiles},
    {Code::FsNotEmpty, "fs.not_empty", "The target folder isn't empty.", Cause::UserAction, false, kDocsFiles},
    {Code::FsCrossVault, "fs.cross_vault", "Files can't go from one vault to another this way.", Cause::UserAction, false, kDocsFiles},
    {Code::FsIntoItself, "fs.into_itself", "A folder can't go into itself.", Cause::UserAction, false, kDocsFiles},
    {Code::FsDenied, "fs.denied", "The account may not do this here.", Cause::Permission, false, kDocsFiles},
    {Code::FsReadOnly, "fs.read_only", "The vault is read-only here.", Cause::Configuration, false, kDocsFiles},
    {Code::UploadInterrupted, "upload.interrupted", "The upload ended before all of it had arrived.", Cause::Network, true, kDocsFiles},

    {Code::InternalError, "internal.error", "Vaulthalla did something it shouldn't have.", Cause::VaulthallaBug, false, kDocsOther},
});
static_assert(kCatalog.size() == kCodes);
static_assert([] {
    for (std::size_t i = 0; i < kCatalog.size(); ++i)
        if (static_cast<std::size_t>(kCatalog[i].code) != i) return false;
    return true;
}());

constexpr auto kStageNames = std::to_array<Named>({
    {"unknown", "working"},
    {"preparing", "getting ready"},
    {"listing", "listing the bucket"},
    {"lookup", "looking up an object"},
    {"planning", "planning the run"},
    {"download", "downloading"},
    {"upload", "uploading"},
    {"multipart", "uploading a large file in parts"},
    {"delete", "deleting"},
    {"manifest", "reading or writing the vault's index in the bucket"},
    {"encrypt", "encrypting"},
    {"decrypt", "decrypting"},
    {"local_read", "reading a file on this server"},
    {"local_write", "writing a file on this server"},
    {"database", "using the database"},
    {"key_rotation", "changing the vault's key"},
    {"trash", "emptying the trash"},
    {"transfer", "moving or copying"},
    {"receive", "receiving an upload"},
});
static_assert(kStageNames.size() == kStages);

constexpr auto kCauseNames = std::to_array<Named>({
    {"unknown", "Unknown"},
    {"credentials", "Credentials"},
    {"permission", "Permission"},
    {"network", "Network"},
    {"provider_limit", "A limit of the provider"},
    {"provider_outage", "A fault at the provider"},
    {"disk", "This server's disk"},
    {"database", "The database"},
    {"configuration", "A setting"},
    {"deployment_dependency", "Something this server depends on"},
    {"integrity", "Content that doesn't match"},
    {"user_action", "Needs a person"},
    {"vaulthalla_bug", "A fault in Vaulthalla"},
});
static_assert(kCauseNames.size() == kCauses);

template <class E, std::size_t N>
E indexOfId(const std::array<Named, N>& names, const std::string_view id) {
    const auto it = std::ranges::find(names, id, &Named::id);
    return it == names.end() ? E{} : static_cast<E>(it - names.begin());
}

}

std::span<const CodeEntry> catalog() { return kCatalog; }
const CodeEntry& entryOf(const Code code) { return kCatalog.at(static_cast<std::size_t>(code)); }
const Named& named(const Stage stage) { return kStageNames.at(static_cast<std::size_t>(stage)); }
const Named& named(const Cause cause) { return kCauseNames.at(static_cast<std::size_t>(cause)); }

Code codeOf(const std::string_view id) {
    const auto it = std::ranges::find(kCatalog, id, &CodeEntry::id);
    return it == kCatalog.end() ? Code::Unknown : it->code;
}
Stage stageOf(const std::string_view id) { return indexOfId<Stage>(kStageNames, id); }
Cause causeOf(const std::string_view id) { return indexOfId<Cause>(kCauseNames, id); }

}
