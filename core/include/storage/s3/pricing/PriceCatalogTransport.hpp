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

// GET of the price catalog bundle (#547): the source serves one static file, the same for every node. Tests replace it
// with a fake; nothing else reaches the network.
class HttpTransport {
public:
    virtual ~HttpTransport() = default;
    [[nodiscard]] virtual HttpReply get(const std::string& url, std::uint32_t timeoutMs) = 0;
};

// A bundle larger than this is refused before it is read in full (the transport stops reading) and again by the store
// whatever the transport returned: the whole catalog is a few hundred KiB.
inline constexpr std::size_t kPriceCatalogBundleMaxBytes = 16u * 1024u * 1024u;

class CurlHttpTransport final : public HttpTransport {
public:
    [[nodiscard]] HttpReply get(const std::string& url, std::uint32_t timeoutMs) override;
};

} // namespace vh::storage::s3::pricing
