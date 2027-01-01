#include "storage/s3/Archive.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/TransferObserver.hpp"
#include "storage/s3/curl/helpers.hpp"
#include "log/Registry.hpp"
#include "storage/s3/Reasons.hpp"

#include <algorithm>

using namespace vh::storage::s3;
using namespace vh::storage::s3::curl;

void Controller::uploadLargeObject(const std::filesystem::path& key,
                                     const std::vector<uint8_t>& buffer,
                                     const uintmax_t partSize,
                                     const std::unordered_map<std::string, std::string>& metadata) const {
    RequestOptions options;
    options.metadata = metadata;
    uploadLargeObject(key, buffer, partSize, options);
}

void Controller::uploadLargeObject(const std::filesystem::path& key,
                                     const std::vector<uint8_t>& buffer,
                                     const uintmax_t partSize,
                                     const RequestOptions& options) const {
    uploadMultipart(key, buffer.size(), partSize, options,
                    [&](const uint64_t offset, const std::span<uint8_t> out) {
        std::ranges::copy(std::span(buffer).subspan(offset, out.size()), out.begin());
        return out.size();
    });
}

void Controller::uploadBufferWithMetadata(
    const std::filesystem::path& key,
    const std::vector<uint8_t>& buffer,
    const std::unordered_map<std::string, std::string>& metadata) const
{
    uploadBufferWithMetadataConditional(key, buffer, metadata, std::nullopt);
}

void Controller::uploadBufferWithMetadata(
    const std::filesystem::path& key,
    const std::vector<uint8_t>& buffer,
    const RequestOptions& options) const
{
    uploadBufferWithMetadataConditional(key, buffer, options, std::nullopt);
}

void Controller::uploadBufferWithMetadataConditional(
    const std::filesystem::path& key,
    const std::vector<uint8_t>& buffer,
    const std::unordered_map<std::string, std::string>& metadata,
    const std::optional<std::string>& ifMatch,
    const std::optional<std::string>& ifNoneMatch) const
{
    RequestOptions options;
    options.metadata = metadata;
    uploadBufferWithMetadataConditional(key, buffer, options, ifMatch, ifNoneMatch);
}

void Controller::uploadBufferWithMetadataConditional(
    const std::filesystem::path& key,
    const std::vector<uint8_t>& buffer,
    const RequestOptions& options,
    const std::optional<std::string>& ifMatch,
    const std::optional<std::string>& ifNoneMatch) const
{
    resetLastPutOutcome();
    enforceRequestPolicy(RequestOp::Put, key.string(), &options);
    recordRequest(RequestKind::Put);
    recordUploadBytes(buffer.size());

    log::Registry::cloud()->debug("[S3Provider] Uploading buffer to S3 key: {}, buffer_size: {}",
                               key.string(), buffer.size());

    // Hash the raw bytes for SigV4
    const std::string payloadHash = sha256Hex(std::string(buffer.begin(), buffer.end()));

    const CurlEasy tmpHandle;
    const auto [canonical, url] = constructPaths(static_cast<CURL*>(tmpHandle), key);

    auto hdrMap = buildHeaderMap(payloadHash);
    hdrMap["content-type"] = "application/octet-stream";
    if (ifMatch) hdrMap["if-match"] = *ifMatch;
    if (ifNoneMatch) hdrMap["if-none-match"] = *ifNoneMatch;
    applyRequestOptions(hdrMap, options);

    const std::string authHeader = buildAuthorizationHeader(apiKey_, "PUT", canonical, hdrMap, payloadHash);

    SList hdrs;
    hdrs.add("Authorization: " + authHeader);
    for (const auto& [k, v] : hdrMap) hdrs.add(k + ": " + v);
    // Avoid Expect: 100-continue stalls on small uploads. This header is not part of the signature.
    hdrs.add("Expect:");

    struct ReadCtx {
        const uint8_t* data{nullptr};
        size_t size{0};
        size_t off{0};
    } ctx{ buffer.data(), buffer.size(), 0 };

    const HttpResponse resp = performCurl([&](CURL* h) {
        curl_easy_setopt(h, CURLOPT_URL, url.c_str());
        curl_easy_setopt(h, CURLOPT_UPLOAD, 1L);
        // Bounded, as a streamed GET is: a stalled provider fails the PUT instead of holding the pass forever. With a
        // deadline (the manifest root) the whole request is bounded too; either way curl closes the connection, and
        // the caller treats the outcome as unknown (a body sent in full may still be committed by the provider).
        curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, 30L);
        curl_easy_setopt(h, CURLOPT_LOW_SPEED_LIMIT, 1L);
        curl_easy_setopt(h, CURLOPT_LOW_SPEED_TIME, 60L);
        if (options.timeout) curl_easy_setopt(h, CURLOPT_TIMEOUT, static_cast<long>(std::max<long long>(1, options.timeout->count())));
        curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs.get());
        curl_easy_setopt(h, CURLOPT_INFILESIZE_LARGE, static_cast<curl_off_t>(ctx.size));
        curl_easy_setopt(h, CURLOPT_READDATA, &ctx);
        curl_easy_setopt(h, CURLOPT_READFUNCTION,
            +[](char* out, size_t size, size_t nmemb, void* userdata) -> size_t {
                auto* c = static_cast<ReadCtx*>(userdata);
                if (!c || !c->data) return 0;

                const size_t max_bytes = size * nmemb;
                const size_t remaining = (c->off < c->size) ? (c->size - c->off) : 0;
                const size_t to_copy = (remaining < max_bytes) ? remaining : max_bytes;

                if (to_copy) {
                    std::memcpy(out, c->data + c->off, to_copy);
                    c->off += to_copy;
                }
                return to_copy; // 0 signals EOF
            });

        // Support rewinds (auth retries, redirects)
        curl_easy_setopt(h, CURLOPT_SEEKDATA, &ctx);
        curl_easy_setopt(h, CURLOPT_SEEKFUNCTION,
            +[](void* userdata, curl_off_t offset, int origin) -> int {
                auto* c = static_cast<ReadCtx*>(userdata);
                if (!c || origin != SEEK_SET || offset < 0) return CURL_SEEKFUNC_CANTSEEK;
                const size_t off = static_cast<size_t>(offset);
                if (off > c->size) return CURL_SEEKFUNC_CANTSEEK;
                c->off = off;
                return CURL_SEEKFUNC_OK;
            });
    });

    if (resp.curl == CURLE_ABORTED_BY_CALLBACK) curl::http::throwIfCancelled();
    if (resp.http == 409 || resp.http == 412) {
        throw ConditionalRequestFailed(
            fmt::format("Conditional S3 PUT failed for {} (HTTP {}): {}", key.string(), resp.http, resp.body),
            reasons::ofAnswer(resp.http, resp.body, resp.hdr));
    }
    // The provider can't evaluate the condition at all (Backblaze B2: 501 NotImplemented for If-Match and
    // If-None-Match): nothing was written. Only a request that carried a condition can mean that.
    if ((ifMatch || ifNoneMatch) && resp.curl == CURLE_OK &&
        (resp.http == 501 || (resp.http == 400 && resp.body.find("<Code>NotImplemented</Code>") != std::string::npos))) {
        throw PreconditionsUnsupported(
            fmt::format("the bucket does not support conditional writes: PUT {} with {} answered HTTP {}", key.string(),
                        ifMatch ? "If-Match" : "If-None-Match", resp.http),
            reasons::ofAnswer(501, resp.body, resp.hdr));
    }

    if (!resp.ok()) throw vh::diag::Error(
        reasons::of(resp.curl, resp.http, resp.body, resp.hdr),
        fmt::format("Failed to upload buffer to S3 (HTTP {}): {}", resp.http, resp.body));
    recordPutResponse(resp.hdr);
}

void Controller::downloadToBuffer(const std::filesystem::path& key, std::vector<uint8_t>& outBuffer) const {
    enforceRequestPolicy(RequestOp::Get, key.string());
    recordRequest(RequestKind::Get);

    CURL* curl = curl_easy_init();
    if (!curl) throw vh::diag::Error(vh::diag::Code::SystemResources, "Failed to init curl for S3 download to buffer");

    const auto [canonicalPath, url] = constructPaths(curl, key);
    const std::string payloadHash = "UNSIGNED-PAYLOAD";
    auto hdrMap = buildHeaderMap(payloadHash);
    const std::string authHeader = buildAuthorizationHeader(apiKey_, "GET", canonicalPath, hdrMap, payloadHash);

    HeaderList headers;
    headers.add("Authorization: " + authHeader);
    for (const auto& [k, v] : hdrMap) headers.add(k + ": " + v);

    struct WriteCtx {
        const Controller* controller;
        std::vector<uint8_t>* data;
        std::string budgetError;
        std::string budgetKind;
    } writeCtx{this, &outBuffer, {}, {}};

    outBuffer.clear();
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers.list);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, +[](char* ptr, size_t size, size_t nmemb, void* userdata) -> size_t {
        auto* ctx = static_cast<WriteCtx*>(userdata);
        const auto bytes = size * nmemb;
        try {
            ctx->controller->recordRequest(RequestKind::DownloadBytes, bytes);
        } catch (const RequestBudgetExceeded& e) {
            ctx->budgetError = e.what();
            ctx->budgetKind = e.kind();
            return 0;
        }
        ctx->data->insert(ctx->data->end(), ptr, ptr + bytes);
        return bytes;
    });
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &writeCtx);
    observeTransfer(curl);

    const CURLcode res = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    curl_easy_cleanup(curl);

    if (!writeCtx.budgetError.empty()) throw RequestBudgetExceeded(writeCtx.budgetError, writeCtx.budgetKind);

    if (res == CURLE_ABORTED_BY_CALLBACK) curl::http::throwIfCancelled();
    if (res != CURLE_OK)
        log::Registry::cloud()->error("[S3Provider] downloadToBuffer failed for {}: CURL={} Response:\n{}",
                                        key.string(), res, curl_easy_strerror(res));

    if (res != CURLE_OK) throw vh::diag::Error(
        reasons::ofTransport(res),
        fmt::format("Failed to download object from S3 to buffer: CURL error {}", res));

    // An error answer's body is never the object's content.
    if (status / 100 != 2) {
        const std::string body(outBuffer.begin(), outBuffer.begin() + static_cast<std::ptrdiff_t>(
                                                                          std::min<std::size_t>(outBuffer.size(), 4096)));
        outBuffer.clear();
        throwGetFailed(key.string(), status, body);
    }
}
