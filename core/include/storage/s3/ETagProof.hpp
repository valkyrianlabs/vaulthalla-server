#pragma once

#include "storage/s3/Controller.hpp"
#include "vault/model/APIKey.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <string>

// Whether a bucket holds what was sent, from the ETag it answers a PUT with: S3's is the MD5 of the body, or of the MD5s
// of a multipart upload's parts, unless the object is encrypted with a KMS or customer key.
namespace vh::storage::s3::etag {

[[nodiscard]] std::string unquoted(std::string etag);

// The ETag S3 computes for the bytes, fed in order, when they are sent in parts of partSize; 0: in one PUT.
class Digest {
public:
    explicit Digest(uint64_t partSize);
    ~Digest();
    void update(std::span<const uint8_t> bytes);
    [[nodiscard]] std::string finish();   // unquoted; once

private:
    struct State;
    std::unique_ptr<State> state_;
};

[[nodiscard]] std::string of(std::span<const uint8_t> bytes, uint64_t partSize);
[[nodiscard]] std::string of(const std::filesystem::path& file, uint64_t partSize);

// True when the answer proves the bucket holds the bytes `expected` was computed from, false when it says nothing (its
// ETag is not known to be a checksum). Throws IntegrityError when it proves they are others.
[[nodiscard]] bool proves(const PutOutcome& answer, const std::string& expected, vault::model::S3Provider provider,
                          const std::string& key);

}
