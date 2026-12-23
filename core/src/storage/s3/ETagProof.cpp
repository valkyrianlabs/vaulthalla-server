#include "storage/s3/ETagProof.hpp"

#include "crypto/util/digest.hpp"
#include "storage/PlaintextReader.hpp"
#include "vault/model/APIKey.hpp"

#include <fmt/format.h>
#include <openssl/evp.h>

#include <algorithm>
#include <cerrno>
#include <fstream>
#include <optional>
#include <system_error>
#include <vector>

namespace vh::storage::s3::etag {

namespace etag_detail {

std::string hexOf(const std::vector<unsigned char>& digest) {
    std::string out;
    for (const auto b : digest) out += fmt::format("{:02x}", b);
    return out;
}

// Where an ETag that is no MD5 can only mean other bytes: measured or documented for these providers. Backblaze B2's
// multipart ETags were never measured.
bool sendsChecksums(const vault::model::S3Provider provider, const bool multipart) {
    using enum vault::model::S3Provider;
    return provider == AWS || provider == CloudflareR2 || (provider == BackblazeB2 && !multipart);
}

}

std::string unquoted(std::string etag) {
    if (etag.size() >= 2 && etag.front() == '"' && etag.back() == '"') etag = etag.substr(1, etag.size() - 2);
    return etag;
}

struct Digest::State {
    explicit State(const uint64_t size) : partSize(size) {}
    uint64_t partSize, inPart{}, parts{};
    std::optional<crypto::util::EvpDigest> part{EVP_md5()};
    std::vector<unsigned char> digests;

    void endPart() {
        const auto d = part->finish();
        digests.insert(digests.end(), d.begin(), d.end());
        ++parts;
        inPart = 0;
        part.emplace(EVP_md5());
    }
};

Digest::Digest(const uint64_t partSize) : state_(std::make_unique<State>(partSize)) {}
Digest::~Digest() = default;

void Digest::update(std::span<const uint8_t> bytes) {
    auto& s = *state_;
    while (!bytes.empty()) {
        const auto take = s.partSize ? std::min<uint64_t>(s.partSize - s.inPart, bytes.size()) : bytes.size();
        s.part->update(bytes.data(), take);
        s.inPart += take;
        bytes = bytes.subspan(take);
        if (s.partSize && s.inPart == s.partSize) s.endPart();
    }
}

std::string Digest::finish() {
    auto& s = *state_;
    if (!s.partSize) return etag_detail::hexOf(s.part->finish());
    if (s.inPart) s.endPart();
    const auto whole = crypto::util::EvpDigest::of(EVP_md5(), s.digests.data(), s.digests.size());
    return etag_detail::hexOf(whole) + "-" + std::to_string(s.parts);
}

std::string of(const std::span<const uint8_t> bytes, const uint64_t partSize) {
    Digest digest(partSize);
    digest.update(bytes);
    return digest.finish();
}

std::string of(const std::filesystem::path& file, const uint64_t partSize) {
    std::ifstream in(file, std::ios::binary);
    if (!in) throw std::system_error(errno, std::generic_category(), "open " + file.string());
    Digest digest(partSize);
    std::vector<uint8_t> buffer(std::size_t{1} << 20);
    while (in) {
        in.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
        digest.update({buffer.data(), static_cast<std::size_t>(in.gcount())});
    }
    if (in.bad()) throw std::system_error(errno, std::generic_category(), "read " + file.string());
    return digest.finish();
}

bool proves(const PutOutcome& answer, const std::string& expected, const vault::model::S3Provider provider,
            const std::string& key) {
    const auto got = unquoted(answer.etag);
    if (got == expected) return true;
    const bool multipart = expected.find('-') != std::string::npos;
    if (got.empty() || !answer.checksum || !etag_detail::sendsChecksums(provider, multipart)) return false;
    throw IntegrityError(fmt::format("the bucket does not hold what was sent as {}: its ETag is {}, the checksum of what "
                                     "was sent {}", key, got, expected));
}

}
