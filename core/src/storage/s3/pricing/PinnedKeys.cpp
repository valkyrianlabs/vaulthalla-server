#include "storage/s3/pricing/PriceCatalogTrust.hpp"

#include <vector>

namespace vh::storage::s3::pricing {

// The hosted price catalog's signing keys (https://storage-rates-api.vaulthalla.cloud, #547). One string per key: the
// base64 line between "-----BEGIN PUBLIC KEY-----" and "-----END PUBLIC KEY-----" of its PEM, with a comment naming
// it and the date it was pinned, e.g.
//     "MCowBQYDK2VwAyEA<rest of the key>",  // hosted price bot, pinned 2026-12-08
// Add the next key one release before the hosted bot switches to it; remove a key only once no published catalog is
// signed by it any more. With no entry the hosted source is refused (fail closed), and PriceCatalogPinnedKeys fails.
std::span<const std::string_view> pinnedPriceCatalogKeys() {
    static const std::vector<std::string_view> keys{
        "MCowBQYDK2VwAyEA3V23Tj9xc0SVd5kqgF+Rm6Q4EeVhlTUm2AeRCfrxIhc=",  // hosted price bot, pinned 2026-12-08
    };
    return keys;
}

} // namespace vh::storage::s3::pricing
