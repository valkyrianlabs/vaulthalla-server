#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace vh::storage::s3::pricing {

struct HttpReply {
    long status{0};
    std::string body;
    std::string error;

    [[nodiscard]] bool ok() const noexcept { return status >= 200 && status < 300 && error.empty(); }
};

// GET of one price-catalog artifact. The source serves static files only (#547): the manifest, profiles and their
// detached signatures. Tests replace it with a fake; nothing else reaches the network.
class HttpTransport {
public:
    virtual ~HttpTransport() = default;
    [[nodiscard]] virtual HttpReply get(const std::string& url, std::uint32_t timeoutMs) = 0;
};

// An artifact larger than this is refused before it is read in full: the whole catalog is a few hundred KiB.
inline constexpr std::size_t kPriceArtifactMaxBytes = 4u * 1024u * 1024u;

class CurlHttpTransport final : public HttpTransport {
public:
    [[nodiscard]] HttpReply get(const std::string& url, std::uint32_t timeoutMs) override;
};

} // namespace vh::storage::s3::pricing
