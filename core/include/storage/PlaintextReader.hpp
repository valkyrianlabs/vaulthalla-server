#pragma once

#include "diag/Reason.hpp"
#include "fs/Fwd.hpp"

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <functional>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace vh::storage {

// One content generation of a vault file. Every content write reseals the file with a fresh random IV, so the
// IV identifies the bytes; an empty file is always the same generation, and a rare unencrypted legacy file is
// identified by size + mtime. Rename and move keep it (except for that legacy case). The etag() is what
// /download/content serves and what an entry's `content_version` carries.
struct Generation {
    uint32_t vault_id{};
    uint32_t file_id{};
    std::string iv_b64;           // empty for unencrypted (empty or legacy) files
    uint32_t key_version{};
    uint64_t size{};              // plaintext size
    std::time_t updated_at{};

    // Changes whenever the content changes; stable across rename/move. Used as the derived-artifact source id.
    [[nodiscard]] std::string sourceId() const;

    // Strong HTTP validator: "g<file_id>-<hex16(sha256(sourceId|key_version|size))>" (quoted).
    [[nodiscard]] std::string etag() const;

    [[nodiscard]] bool encrypted() const { return !iv_b64.empty(); }
};

// The generation of a file as currently recorded (no I/O beyond the model).
[[nodiscard]] Generation generationOf(const ::vh::fs::model::File& file);

// Thrown when the bytes of a generation fail authentication (GCM tag mismatch), including mid-stream: an
// optimistic reader may already have released some bytes before verification completed.
class IntegrityError final : public std::runtime_error, public diag::Reasoned {
public:
    explicit IntegrityError(const std::string& message)
        : std::runtime_error(message), Reasoned(diag::Code::IntegrityMismatch) {}
};

// The bytes are not available locally and policy forbids fetching them (remote policy "off", or the remote
// request/price budget refused the fetch, or the provider gives this server no credentials: aws::SessionError).
class ContentUnavailable : public std::runtime_error, public diag::Reasoned {
public:
    // `why`: of what stood in the way, where that is known.
    explicit ContentUnavailable(const std::string& message, diag::Reason why = {})
        : std::runtime_error(message), Reasoned(known(std::move(why))) {}

private:
    [[nodiscard]] static diag::Reason known(diag::Reason why) {
        if (why.code == diag::Code::Unknown) why.code = diag::Code::ContentUnavailable;
        return why;
    }
};

// The object is in an archive storage class and can't be read until the provider has restored it (vh fs restore).
// Trying again changes nothing before then, unlike other ContentUnavailable reasons. Built by s3::archive
// (storage/s3/Archive.hpp).
class ContentArchived final : public ContentUnavailable {
public:
    ContentArchived(std::string storageClass, const bool restoring, const std::string& message)
        : ContentUnavailable(message, {.code = diag::Code::S3Archived}), storageClass_(std::move(storageClass)), restoring_(restoring) {}

    [[nodiscard]] const std::string& storageClass() const noexcept { return storageClass_; }   // "" = not named
    [[nodiscard]] bool restoring() const noexcept { return restoring_; }   // a restore is known to be under way

private:
    std::string storageClass_;
    bool restoring_{false};
};

// A file that is only in the vault's buckets, and what stops this server from downloading it: no room on its disk
// ("fetch_no_space") or a limit on requests or cost ("fetch_budget").
class FetchRefused final : public ContentUnavailable {
public:
    FetchRefused(std::string code, const std::string& message, diag::Reason why = {.code = diag::Code::BudgetPrice})
        : ContentUnavailable(message, std::move(why)), code_(std::move(code)) {}

    [[nodiscard]] const std::string& code() const noexcept { return code_; }

private:
    std::string code_;
};

enum class IntegrityPolicy {
    FromConfig,  // preview.media.integrity
    Optimistic,  // serve immediately, verify the whole GCM message once in the background, abort on failure
    Strict       // verify the whole message before releasing any byte
};

enum class RemoteFetchPolicy {
    FromConfig,  // preview.media.remote
    Hydrate,     // fetch the whole object once (metered, budgeted), verify, keep the local ciphertext copy
    Ranged,      // opt-in: metered ranged GETs bound to the object version (If-Match); no per-range authentication
    Off          // never fetch: ContentUnavailable for remote-only files
};

struct ReaderOptions {
    IntegrityPolicy integrity{IntegrityPolicy::FromConfig};
    RemoteFetchPolicy remote{RemoteFetchPolicy::FromConfig};
};

// Positioned plaintext access to one file generation, without materializing plaintext anywhere but the caller's
// buffer. The single funnel every byte consumer (download, media, models, previews, thumbnails, converters,
// text) goes through, so a future at-rest format is an implementation detail of the reader.
class PlaintextReader {
public:
    virtual ~PlaintextReader() = default;

    [[nodiscard]] virtual uint64_t size() const = 0;

    // Reads up to out.size() bytes at offset and returns the count (0 at or past EOF). Short reads happen only at
    // EOF. Throws IntegrityError when the generation failed verification, std::system_error on I/O failure.
    virtual std::size_t read(uint64_t offset, std::span<uint8_t> out) = 0;

    [[nodiscard]] virtual const Generation& generation() const = 0;

    // The whole content, authenticated before it is returned when the format allows it (one pass, no
    // separate verification read). Throws std::length_error over maxBytes. Default: sequential read().
    [[nodiscard]] virtual std::vector<uint8_t> readAllAuthenticated(uint64_t maxBytes);

    // Blocks until the whole generation is authenticated, throwing IntegrityError when it is not. For a consumer
    // that streamed every byte through read() and must not vouch for them (a ZIP member's CRC) until they are known
    // good. Default: nothing to wait for (readers whose format has no whole-message check, or already checked it).
    virtual void requireAuthenticated() {}

    // Whether every byte read() returns, and has returned, was authenticated before it was. When it was not (yet), the
    // consumer may use the bytes, but must not record anything that vouches for them. Default: nobody checked.
    [[nodiscard]] virtual bool readsAreAuthenticated() const { return false; }

    // A reader whose read() may wait for long asks this now and then, and throws once it is true. Default: none waits.
    virtual void interruptWith(std::function<bool()>) {}
};

// Reads the whole content into memory, refusing (std::length_error) anything larger than maxBytes. For small
// inputs only (thumbnail sources, text documents, converter inputs with their own caps). Authenticated.
[[nodiscard]] std::vector<uint8_t> readAll(PlaintextReader& reader, uint64_t maxBytes);

}
