#include "storage/s3/Controller.hpp"
#include "aws/RolesAnywhere.hpp"
#include "concurrency/Backoff.hpp"
#include "recovery/usage/Ledger.hpp"
#include "log/Registry.hpp"
#include "storage/OpenUploads.hpp"
#include "storage/RemoteAccess.hpp"
#include "storage/s3/Reasons.hpp"
#include "storage/s3/TransferObserver.hpp"

#include <pugixml.hpp>
#include <algorithm>
#include <optional>
#include <regex>
#include <thread>

using namespace vh::storage::s3;
using namespace vh::storage::s3::curl;

namespace {
// 1-2 s before the first retry of a part, then twice as long each time, up to 15-30 s. Jittered, so parallel uploads
// that lost their connections together don't come back together.
std::chrono::milliseconds partRetryPause(const unsigned retry) {
    const auto floor = std::min(std::chrono::seconds(1U << std::min(retry, 4U)), std::chrono::seconds(15));
    return vh::concurrency::jitteredBackoff(1, floor, 2 * floor);
}
}

void Controller::pauseBeforePartRetry(const std::chrono::milliseconds pause) const {
    const auto until = std::chrono::steady_clock::now() + pause;
    for (;;) {
        curl::http::throwIfCancelled();
        const auto left = std::chrono::ceil<std::chrono::milliseconds>(until - std::chrono::steady_clock::now());
        if (left <= std::chrono::milliseconds::zero()) return;
        std::this_thread::sleep_for(std::min(left, std::chrono::milliseconds(100)));
    }
}

void Controller::uploadMultipart(const std::filesystem::path& key, const uint64_t size,
                                 const uintmax_t partSize, const RequestOptions& options,
                                 const MultipartRead& read) const {
    resetLastPutOutcome();
    constexpr uint64_t maxPartBytes = uint64_t{5} << 30;
    constexpr uint64_t maxObjectBytes = uint64_t{5} << 40;
    constexpr uint64_t maxParts = 10000;
    if (!size || size > maxObjectBytes || !partSize || partSize > maxPartBytes || (size - 1) / partSize >= maxParts)
        throw std::invalid_argument("Invalid multipart source size or part size");

    const auto parts = (size - 1) / partSize + 1;
    const MultipartScope scope(*this, parts);
    std::vector<std::string> etags;
    etags.reserve(parts);
    const auto uploadId = initiateMultipartUpload(key, options);
    if (uploadId.empty()) throw vh::diag::Error(vh::diag::Code::S3BadAnswer, "Failed to initiate multipart upload for: " + key.string());

    auto retriesLeft = multipartRetryAllowance(parts);
    std::optional<open_uploads::Recorded> open;
    try {
        open.emplace(usageRemote(), bucket_, key.string(), uploadId);   // one that can't be recorded isn't used
        for (uint64_t offset = 0; offset < size;) {
            const auto number = static_cast<int>(etags.size() + 1);
            const auto length = std::min<uint64_t>(partSize, size - offset);
            std::string part(length, '\0');
            try {
                if (read(offset, {reinterpret_cast<uint8_t*>(part.data()), part.size()}) != part.size())
                    throw vh::diag::Error({.code = vh::diag::Code::ContentChanged, .stage = vh::diag::Stage::LocalRead},
                                      "Multipart source ended before its recorded size");
                std::string etag;
                // Reuse the upload ID, number, and verified bytes. A provider that stored the first attempt
                // replaces that part on retry. Initiate and complete have different ambiguity and aren't retried.
                for (unsigned retry = 0;; ++retry) {
                    try {
                        uploadPart(key, uploadId, number, part, etag);
                        break;
                    } catch (const RetryableUploadPartError& e) {
                        if (retry == MULTIPART_PART_RETRIES || retriesLeft == 0) throw;
                        --retriesLeft;
                        etag.clear();
                        const auto pause = partRetryPause(retry);
                        log::Registry::cloud()->warn("[S3Provider] {} ({} parts): {}; retry {} of {} in {} ms",
                                                     key.string(), parts, e.what(), retry + 1,
                                                     MULTIPART_PART_RETRIES, pause.count());
                        if (auto* watching = ScopedTransferObserver::current())
                            watching->retrying({.part = etags.size() + 1, .parts = parts, .attempt = retry + 1,
                                                .attempts = MULTIPART_PART_RETRIES, .pause = pause,
                                                .connection = e.connection()});
                        pauseBeforePartRetry(pause);
                    }
                }
                if (etag.empty()) throw vh::diag::Error(vh::diag::Code::S3BadAnswer, "The provider returned no ETag");
                etags.push_back(std::move(etag));
            } catch (const RequestBudgetExceeded&) {
                throw;
            } catch (const curl::http::Cancelled&) {   // stopped, which is no failure of the upload
                throw;
            } catch (const remote_access::Restricted&) {
                throw;
            } catch (const std::exception& e) {
                throw vh::diag::Error(vh::diag::reasonOf(e), fmt::format("Multipart upload of {} failed at part {}: {}",
                                                                 key.string(), number, e.what()));
            }
            offset += length;
            if (auto* watching = ScopedTransferObserver::current()) watching->confirmed(offset);
        }
        completeMultipartUpload(key, uploadId, etags);
        open->ended();
    } catch (...) {
        // Abort this attempt only. An already completed upload is no longer open and is unaffected.
        try {
            abortMultipartUpload(key, uploadId);
            if (open) open->ended();
        } catch (const std::exception& e) {
            log::Registry::cloud()->warn("[S3Provider] Failed to abort multipart upload for {}: {}",
                                         key.string(), e.what());
        }
        throw;
    }
}

std::string Controller::initiateMultipartUpload(
    const std::filesystem::path& key,
    const std::unordered_map<std::string, std::string>& metadata) const {
    RequestOptions options;
    options.metadata = metadata;
    return initiateMultipartUpload(key, options);
}

std::string Controller::initiateMultipartUpload(
    const std::filesystem::path& key,
    const RequestOptions& options) const {
    enforceRequestPolicy(RequestOp::Put, key.string(), &options);
    {
        const vh::recovery::usage::ScopedRequestTag tag(vh::recovery::usage::RequestTag::MultipartInitiate);
        recordRequest(RequestKind::MultipartPut);
    }

    CURL* curl = curl_easy_init();
    if (!curl) throw vh::diag::Error(vh::diag::Code::SystemResources, "Failed to init curl for S3 multipart upload");

    const auto keyStr = key.u8string();
    const auto [canonicalPath, url] = constructPaths(curl, keyStr, "?uploads");
    const std::string payloadHash = "UNSIGNED-PAYLOAD";

    auto hdrMap = buildHeaderMap(payloadHash);
    applyRequestOptions(hdrMap, options);
    // The object's Content-Type comes from the initiate request: opaque_v1 objects are octet-stream (spec 01 §4.3).
    if (opaqueLayout()) hdrMap["content-type"] = "application/octet-stream";

    const std::string authHeader = buildAuthorizationHeader(apiKey_, "POST", canonicalPath, hdrMap, payloadHash);

    HeaderList headers;
    headers.add("Authorization: " + authHeader);
    for (const auto& [k, v] : hdrMap) headers.add(k + ": " + v);

    std::string response;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers.list);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "");
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(0));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, writeToString);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);

    CURLcode res = curl_easy_perform(curl);
    long httpCode = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &httpCode);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK || httpCode != 200) {
        response = aws::redactSignedEcho(std::move(response));
        log::Registry::cloud()->error("[S3Provider] initiateMultipartUpload failed: CURL={} HTTP={} Response:\n{}",
                                    res, httpCode, response);
        throw vh::diag::Error(reasons::of(res, httpCode, response),
                          fmt::format("Failed to initiate multipart upload for: {} ({}): {}", key.string(),
                                      res == CURLE_OK ? fmt::format("HTTP {}", httpCode) : std::string(curl_easy_strerror(res)),
                                      response));
    }

    std::smatch m;
    std::regex re(R"(<UploadId>([^<]+)</UploadId>)");
    if (std::regex_search(response, m, re) && m.size() > 1)
        return m[1].str();

    log::Registry::cloud()->error("[S3Provider] initiateMultipartUpload failed to parse UploadId from response: {}", response);
    return "";
}

void Controller::uploadPart(const std::filesystem::path& key, const std::string& uploadId,
                             const int partNumber, const std::string& partData, std::string& etagOut) const {
    enforceRequestPolicy(RequestOp::Put, key.string());
    {
        const vh::recovery::usage::ScopedRequestTag tag(vh::recovery::usage::RequestTag::MultipartPart);
        recordRequest(RequestKind::MultipartPut);
    }
    recordUploadBytes(partData.size());

    // Within an upload the parts share one connection, so only the first pays for the TCP and TLS handshakes and for
    // finding the link's speed. A handle that fails or throws below is closed, not put back.
    auto* scope = MultipartScope::of(*this);
    CurlHandle handle = scope ? std::move(scope->connection_) : nullptr;
    if (!handle) handle.reset(curl_easy_init());
    CURL* curl = handle.get();
    if (!curl) throw vh::diag::Error(vh::diag::Code::SystemResources, "Failed to init curl for S3 multipart upload");

    const auto keyStr = key.u8string();
    const std::string query = "?partNumber=" + std::to_string(partNumber) + "&uploadId=" + uploadId;
    const auto [canonicalPath, url] = constructPaths(curl, keyStr, query);

    const std::string payloadHash = sha256Hex(partData);
    auto hdrMap = buildHeaderMap(payloadHash);
    const std::string authHeader = buildAuthorizationHeader(apiKey_, "PUT", canonicalPath, hdrMap, payloadHash);

    HeaderList headers;
    headers.add("Content-Type: application/octet-stream");
    headers.add("Authorization: " + authHeader);
    for (const auto& [k, v] : hdrMap) headers.add(k + ": " + v);

    std::string respHdr;
    std::string respBody;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    // As for a buffer upload: a connection that stalls or dies without a word fails the part instead of holding it.
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L);
    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 60L);
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "PUT");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers.list);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, partData.data());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(partData.size()));
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, writeToString);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &respHdr);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, writeToString);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &respBody);
    observeTransfer(curl);

    const CURLcode res = curl_easy_perform(curl);
    long httpCode = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &httpCode);

    if (res == CURLE_ABORTED_BY_CALLBACK) curl::http::throwIfCancelled();
    if (res != CURLE_OK || httpCode != 200) {
        const auto error = fmt::format("Failed to upload part {}: CURL={} HTTP={}{}", partNumber, res, httpCode,
                                       res == CURLE_OK ? "" : fmt::format(" ({})", curl_easy_strerror(res)));
        auto why = reasons::of(res, httpCode, respBody, respHdr);
        if (retryableUploadFailure(res, httpCode, respBody))
            throw RetryableUploadPartError(error, res != CURLE_OK, std::move(why));
        throw vh::diag::Error(std::move(why), error);
    }

    if (!extractETag(respHdr, etagOut))
        throw vh::diag::Error(vh::diag::Code::S3BadAnswer, fmt::format("Failed to extract ETag for uploaded part {}", partNumber));
    if (scope) {
        curl_easy_reset(handle.get());   // drops the pointers into this call, keeps the open connection
        scope->connection_ = std::move(handle);
    }
}

void Controller::completeMultipartUpload(const std::filesystem::path& key, const std::string& uploadId,
                                         const std::vector<std::string>& etags) const {
    enforceRequestPolicy(RequestOp::Put, key.string());
    resetLastPutOutcome();
    if (etags.empty()) throw std::runtime_error("No ETags provided to completeMultipartUpload");
    recordRequest(RequestKind::MultipartPut);

    CURL* curl = curl_easy_init();
    if (!curl) throw vh::diag::Error(vh::diag::Code::SystemResources, "Failed to init curl for S3 complete multipart upload");

    std::u8string keyStr = key.u8string();
    const std::string query = "?uploadId=" + uploadId;
    const auto [canonicalPath, url] = constructPaths(curl, keyStr, query);

    const auto body = composeMultiPartUploadXMLBody(etags);
    const std::string payloadHash = sha256Hex(body);
    auto hdrMap = buildHeaderMap(payloadHash);
    const std::string authHeader = buildAuthorizationHeader(apiKey_, "POST", canonicalPath, hdrMap, payloadHash);

    HeaderList headers;
    headers.add("Content-Type: application/xml");
    headers.add("Authorization: " + authHeader);
    for (const auto& [k, v] : hdrMap) headers.add(k + ": " + v);

    std::string response;
    std::string responseHeaders;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "POST");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers.list);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.data());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body.size()));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, writeToString);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, writeToString);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &responseHeaders);

    CURLcode res = curl_easy_perform(curl);
    long httpCode = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &httpCode);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK || httpCode != 200) {
        response = aws::redactSignedEcho(std::move(response));
        log::Registry::cloud()->error("[S3Provider] completeMultipartUpload failed: CURL={} HTTP={} Response:\n{}",
                                    res, httpCode, response);
        throw vh::diag::Error(
            reasons::of(res, httpCode, response, responseHeaders),
            fmt::format("Failed to complete multipart upload to S3 (HTTP {}): {}", httpCode, response));
    }

    // S3 answers 200 before it finishes combining the parts and reports a later failure in the body (<Error>).
    pugi::xml_document doc;
    const auto parsed = doc.load_string(response.c_str());
    if (parsed && doc.child("Error")) {
        log::Registry::cloud()->error("[S3Provider] completeMultipartUpload failed after HTTP 200: {}",
                                      aws::redactSignedEcho(response));
        throw vh::diag::Error(reasons::ofAnswer(httpCode, response, responseHeaders),
                          fmt::format("Failed to complete multipart upload to S3 ({}): {}",
                                             doc.child("Error").child_value("Code"),
                                             doc.child("Error").child_value("Message")));
    }
    const std::string etag = parsed ? doc.child("CompleteMultipartUploadResult").child_value("ETag") : "";
    if (etag.empty()) throw vh::diag::Error(vh::diag::Code::S3BadAnswer, "Multipart completion did not confirm the stored object");
    recordPutResponse(responseHeaders, etag);
}

void Controller::abortMultipartUpload(const std::filesystem::path& key, const std::string& uploadId) const {
    enforceRequestPolicy(RequestOp::Delete, key.string());
    // Also when the remote was closed or paused midway: it only takes back the parts sent, which the provider would
    // go on billing.
    recordRequest(RequestKind::Delete, 1, false);

    CURL* curl = curl_easy_init();
    if (!curl) throw vh::diag::Error(vh::diag::Code::SystemResources, "Failed to init curl for S3 abort multipart upload");

    const auto keyStr = key.u8string();
    const std::string query = "?uploadId=" + uploadId;
    const auto [canonicalPath, url] = constructPaths(curl, keyStr, query);

    const std::string payloadHash = sha256Hex("");
    auto hdrMap = buildHeaderMap(payloadHash);
    const std::string authHeader = buildAuthorizationHeader(apiKey_, "DELETE", canonicalPath, hdrMap, payloadHash);

    HeaderList headers;
    headers.add("Authorization: " + authHeader);
    for (const auto& [k, v] : hdrMap) headers.add(k + ": " + v);

    std::string response;
    std::string responseHeaders;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "DELETE");
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers.list);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L);
    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 60L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, writeToString);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, writeToString);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &responseHeaders);

    const CURLcode res = curl_easy_perform(curl);
    long httpCode = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &httpCode);
    curl_easy_cleanup(curl);

    if (res == CURLE_OK && httpCode / 100 == 2) return;
    auto why = reasons::of(res, httpCode, response, responseHeaders);
    if (res == CURLE_OK && why.upstream && why.upstream->code == "NoSuchUpload") return;   // complete or aborted already
    throw vh::diag::Error(std::move(why), res == CURLE_OK
                                              ? fmt::format("Failed to abort multipart upload to S3 (HTTP {}): {}", httpCode,
                                                            aws::redactSignedEcho(std::move(response)))
                                              : fmt::format("Failed to abort multipart upload to S3: {}", curl_easy_strerror(res)));
}
