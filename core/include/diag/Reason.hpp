#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

// Why something failed, as data: what the code that saw it fail knows. It travels up on the exception (Reasoned), so nobody
// above has to read a message to learn it. Words, cause and defaults of each code: diag/Catalog.hpp. What is stored and told:
// diag/Failure.hpp.
//
// Nothing here may name a file, a path, a bucket, a URL or a secret: these fields leave the server in support bundles.
namespace vh::diag {

// The step that failed. Stored and sent by its id (Catalog.cpp): add at the end, never rename or reuse one.
enum class Stage : std::uint8_t {
    Unknown,
    Preparing,     // before the run's own work: the bucket's state, its access, the checks
    Listing,       // the bucket's listing, or reading what is known of it
    Lookup,        // asking for one object (HEAD)
    Planning,
    Download,
    Upload,
    Multipart,
    Delete,
    Manifest,      // the vault's index in the bucket: reading or writing it
    Encrypt,
    Decrypt,
    LocalRead,
    LocalWrite,
    Database,
    KeyRotation,
    Trash,
    Transfer,      // a move, a rename or a copy inside the vault
    Receive        // an upload through a share link
};
inline constexpr std::size_t kStages = static_cast<std::size_t>(Stage::Receive) + 1;

// What kind of thing it is, which says who can do something about it.
enum class Cause : std::uint8_t {
    Unknown,
    Credentials,
    Permission,
    Network,
    ProviderLimit,
    ProviderOutage,
    Disk,
    Database,
    Configuration,
    DeploymentDependency,   // something else this server relies on: its clock, its certificates, another writer of the bucket
    Integrity,
    UserAction,             // nothing is broken: somebody has to decide, or ask for something else
    VaulthallaBug
};
inline constexpr std::size_t kCauses = static_cast<std::size_t>(Cause::VaulthallaBug) + 1;

// Stored and sent by its id, in this order in the catalog: add at the end, never rename or reuse one
// (FailureCatalog.IdsOnlyEverGrow).
enum class Code : std::uint8_t {
    Unknown,
    S3AccessDenied,
    S3BadCredentials,
    S3ExpiredCredentials,
    S3ClockSkew,
    S3WrongRegion,
    S3NoSuchBucket,
    S3NoSuchKey,
    S3Changed,
    S3Archived,
    S3SlowDown,
    S3QuotaExceeded,
    S3TooLarge,
    S3Unavailable,
    S3RequestTimeout,
    S3Unsupported,
    S3Rejected,
    S3BadAnswer,
    AwsSignInRefused,
    AwsSignInUnreachable,
    AwsCertificate,
    NetDns,
    NetConnect,
    NetTimeout,
    NetLost,
    NetTls,
    NetCertificate,
    NetFailed,
    DiskFull,
    DiskPermission,
    DiskReadOnly,
    DiskMissing,
    DiskIo,
    DiskFailed,
    SystemResources,
    DbUnavailable,
    DbBusy,
    DbConflict,
    DbFull,
    DbFailed,
    IntegrityMismatch,
    KeyMissing,
    ContentUnavailable,
    ContentChanged,
    BudgetRequests,
    BudgetPrice,
    BucketRestricted,
    BucketProtected,
    BucketReplaced,
    BucketUnverified,
    BucketAhead,
    ManifestRefused,
    ManifestConflict,
    ManifestUnsettled,
    ManifestIncomplete,
    ManifestStopped,
    ServerOutdated,
    IndexStale,
    ConfigUnsupported,
    FilesNeedDecision,
    FsExists,
    FsNotFound,
    FsNotEmpty,
    FsCrossVault,
    FsIntoItself,
    FsDenied,
    FsReadOnly,
    UploadInterrupted,
    InternalError
};
inline constexpr std::size_t kCodes = static_cast<std::size_t>(Code::InternalError) + 1;

// What a provider answered. Made by upstream() below, which drops anything that isn't shaped like one.
struct Upstream {
    std::optional<int> http_status{};
    std::string code{};         // "AccessDenied"; "" when it named none
    std::string request_id{};   // the provider's own, to quote to its support; ""
    std::string region{};       // where it says the bucket is, when it was asked in another region; ""

    [[nodiscard]] bool empty() const noexcept { return !http_status && code.empty() && request_id.empty() && region.empty(); }
    bool operator==(const Upstream&) const = default;
};
[[nodiscard]] Upstream upstream(long httpStatus, std::string_view code, std::string_view requestId = {},
                                std::string_view region = {});

struct Reason {
    Code code{Code::Unknown};
    std::optional<Stage> stage{};      // unset: whoever catches it knows
    std::optional<bool> retryable{};   // unset: the code's default
    std::optional<Upstream> upstream{};
};

// Mixed into an exception that knows why it is thrown.
class Reasoned {
public:
    explicit Reasoned(Reason reason) : reason_(std::move(reason)) {}
    explicit Reasoned(const Code code) : reason_{.code = code} {}
    virtual ~Reasoned() = default;
    Reasoned(const Reasoned&) = default;
    Reasoned(Reasoned&&) = default;
    Reasoned& operator=(const Reasoned&) = default;
    Reasoned& operator=(Reasoned&&) = default;

    [[nodiscard]] const Reason& reason() const noexcept { return reason_; }
    // The step, where the thrower didn't know it. For a handler that rethrows: `catch (Reasoned& e) { e.at(…); throw; }`.
    void at(const Stage stage) noexcept {
        if (!reason_.stage) reason_.stage = stage;
    }

private:
    Reason reason_;
};

// An exception that says nothing but its message and why.
class Error final : public std::runtime_error, public Reasoned {
public:
    Error(Reason reason, const std::string& message) : std::runtime_error(message), Reasoned(std::move(reason)) {}
    Error(const Code code, const std::string& message) : std::runtime_error(message), Reasoned(code) {}
};

// Runs `fn`; an exception that knows why but not where gets `stage`.
template <class Fn>
decltype(auto) during(const Stage stage, Fn&& fn) {
    try {
        return std::forward<Fn>(fn)();
    } catch (Reasoned& e) {
        e.at(stage);
        throw;
    }
}

// What an exception says of itself: its own reason, that of the one it was thrown with (std::throw_with_nested), or what its type
// tells (errno, libpqxx, the connection pool, a refusal of ops::). Code::Unknown when that is nothing. Never by its text.
[[nodiscard]] Reason reasonOf(const std::exception& e);
[[nodiscard]] Reason reasonOf(int error, std::optional<Stage> stage = std::nullopt);   // an errno of this server's own files
[[nodiscard]] Reason reasonOfTransfer(int error);   // an errno of a move, a rename or a copy, which has words of its own

}
