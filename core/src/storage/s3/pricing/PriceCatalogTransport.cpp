#include "storage/s3/pricing/PriceCatalogTransport.hpp"

#include "storage/s3/curl/helpers.hpp"

#include <curl/curl.h>
#include <utility>

namespace vh::storage::s3::pricing {
namespace {

struct PriceArtifactSink {
    std::string body;
    bool truncated{false};
};

size_t priceArtifactWrite(const char* ptr, const size_t size, const size_t nmemb, void* userdata) {
    auto* sink = static_cast<PriceArtifactSink*>(userdata);
    const auto bytes = size * nmemb;
    if (sink->body.size() + bytes > kPriceCatalogBundleMaxBytes) {
        sink->truncated = true;
        return 0;  // aborts the transfer (CURLE_WRITE_ERROR)
    }
    sink->body.append(ptr, bytes);
    return bytes;
}

} // namespace

HttpReply CurlHttpTransport::get(const std::string& url, const std::uint32_t timeoutMs) {
    vh::storage::s3::curl::ensureCurlGlobalInit();

    CURL* curl = curl_easy_init();
    if (!curl) return {.status = 0, .body = "", .error = "curl_easy_init failed"};

    PriceArtifactSink sink;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https,http");
    // Redirects are never followed: the source policy authorizes the configured host, and a redirect would let that
    // host send the request somewhere the policy forbids (Full Sovereignty never contacts Vaulthalla Cloud).
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, static_cast<long>(timeoutMs));
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(timeoutMs));
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, priceArtifactWrite);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);

    const CURLcode code = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_cleanup(curl);

    std::string error;
    if (sink.truncated) error = "price catalog bundle larger than " + std::to_string(kPriceCatalogBundleMaxBytes) + " bytes";
    else if (code != CURLE_OK) error = curl_easy_strerror(code);
    return {.status = status, .body = std::move(sink.body), .error = std::move(error)};
}

} // namespace vh::storage::s3::pricing
