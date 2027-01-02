#include "storage/s3/Controller.hpp"
#include "aws/RolesAnywhere.hpp"
#include "aws/Credentials.hpp"
#include "storage/RemoteAccess.hpp"
#include "recovery/usage/Ledger.hpp"
#include "storage/ScopedS3RequestUsageCapture.hpp"
#include "vault/model/APIKey.hpp"
#include "storage/s3/curl/helpers.hpp"
#include "storage/s3/curl/Http.hpp"
#include "log/Registry.hpp"
#include "storage/s3/Reasons.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <curl/curl.h>
#include <fmt/format.h>
#include <pugixml.hpp>
#include <sstream>
#include <string_view>
#include <utility>
#include <vector>

using namespace vh::vault::model;
using namespace vh::storage::s3::curl;

namespace vh::storage::s3 {
    namespace {
        thread_local std::vector<ScopedS3RequestUsageCapture*> requestUsageCaptures;

        bool isNoSuchKeyDeleteResponse(const HttpResponse& resp) {
            if (resp.curl != CURLE_OK || resp.http != 404) return false;
            return resp.body.find("NoSuchKey") != std::string::npos ||
                   resp.body.find("<Code>NotFound</Code>") != std::string::npos;
        }
    }

    Controller::Controller(const std::shared_ptr<APIKey>& apiKey, std::string bucket)
    : apiKey_(apiKey), bucket_(std::move(bucket)) {
        if (!apiKey_) throw std::runtime_error("S3Provider requires a valid S3APIKey");
        identity_ = upstream::identityFor(*apiKey_, bucket_);
        ensureCurlGlobalInit();
    }

    Controller::~Controller() = default;

    void Controller::setRequestBudget(const S3RequestBudget& budget) const {
        std::scoped_lock lock(metricsMutex_);
        requestBudget_ = budget;
    }

    void Controller::clearRequestBudget() const {
        std::scoped_lock lock(metricsMutex_);
        requestBudget_.reset();
    }

    void Controller::resetRequestMetrics() const {
        std::scoped_lock lock(metricsMutex_);
        metrics_ = {};
        ordinaryPutRequests_ = 0;
    }

    S3RequestMetrics Controller::requestMetrics() const {
        std::scoped_lock lock(metricsMutex_);
        return metrics_;
    }

    void Controller::pushRequestUsageCapture(ScopedS3RequestUsageCapture* capture) {
        if (capture) requestUsageCaptures.push_back(capture);
    }

    void Controller::popRequestUsageCapture(ScopedS3RequestUsageCapture* capture) noexcept {
        if (!capture || requestUsageCaptures.empty()) return;
        if (requestUsageCaptures.back() == capture) {
            requestUsageCaptures.pop_back();
            return;
        }
        const auto it = std::find(requestUsageCaptures.rbegin(), requestUsageCaptures.rend(), capture);
        if (it != requestUsageCaptures.rend())
            requestUsageCaptures.erase(std::next(it).base());
    }

    thread_local Controller::MultipartScope* Controller::MultipartScope::current_ = nullptr;

    Controller::MultipartScope::MultipartScope(const Controller& owner, const uint64_t parts)
        : owner_(owner), previous_(current_),
          remainingPuts_(parts + 2 + multipartRetryAllowance(parts)) { // initiate + parts + complete, and the retries
        for (auto* capture : requestUsageCaptures) capture->checkPut(parts + 2);
        current_ = this;
    }

    Controller::MultipartScope::~MultipartScope() {
        current_ = previous_;
    }

    Controller::MultipartScope* Controller::MultipartScope::of(const Controller& owner) noexcept {
        return current_ && &current_->owner_ == &owner ? current_ : nullptr;
    }

    void Controller::refusePutBudget(const std::string& reason) const {
        metrics_.budget_exceeded = true;
        metrics_.budget_exceeded_reason = reason;
        throw RequestBudgetExceeded(reason, "PUT");
    }

    void Controller::recordPutRequests(const RequestKind kind, const uint64_t amount) const {
        // The multipart driver gives each upload its own allowance. Raw requests outside that driver still
        // draw on the ordinary budget. Both contribute to the same usage metrics.
        auto* multipart = MultipartScope::of(*this);
        if (kind == RequestKind::MultipartPut && multipart) {
            if (amount > multipart->remainingPuts_) refusePutBudget("S3 multipart upload request budget exceeded for PUT");
            multipart->remainingPuts_ -= amount;
        } else {
            const auto limit = requestBudget_ ? requestBudget_->max_put_requests : std::nullopt;
            if (limit && amount > *limit - std::min(*limit, ordinaryPutRequests_))
                refusePutBudget("S3 request budget exceeded for PUT");
            ordinaryPutRequests_ += amount;
        }
        metrics_.put_requests += amount;
    }

    void Controller::recordRequest(const RequestKind kind, const uint64_t amount, const bool gated) const {
        // Hard protection (#237): every metered request of a bucket controller passes here before it is sent, so a
        // lock set while a sync pass, hydrate, purge or retry is in flight stops its next request. Bytes of a GET
        // already granted are not re-checked mid-stream.
        if (kind != RequestKind::DownloadBytes) upstream::guard::require(identity_);
        // The remote's access gate (storage/RemoteAccess.hpp), the last line behind the sync pass, upload,
        // delete, publish and hydrate checks: no write leaves a read-only vault, no request at all one without access.
        if (const auto remote = usageRemote(); gated && remote.vault_id != 0 && kind != RequestKind::DownloadBytes) {
            if (kind == RequestKind::Put || kind == RequestKind::MultipartPut ||
                kind == RequestKind::Copy || kind == RequestKind::Delete)
                remote_access::requireWrite(remote, kind == RequestKind::Delete ? "DELETE"
                                                    : kind == RequestKind::Copy ? "COPY" : "PUT");
            else remote_access::requireRead(remote, kind == RequestKind::List ? "LIST"
                                                    : kind == RequestKind::Head ? "HEAD" : "GET");
        }
        // A Roles Anywhere key without a usable session refuses here, before anything is counted or opened.
        if (kind != RequestKind::DownloadBytes && apiKey_) aws::requireCredentials(*apiKey_);
        // Every capture active on this thread sees the request: a nested capture (a preview hydrate's own cap
        // inside an S3 gateway request) must not hide it from the outer one. All captures and the engine-wide
        // budget are checked before anything is recorded.
        const auto checkCapture = [&](const ScopedS3RequestUsageCapture* capture) {
            switch (kind) {
            case RequestKind::List:
                capture->checkList(amount);
                break;
            case RequestKind::Head:
                capture->checkHead(amount);
                break;
            case RequestKind::Get:
                capture->checkGet(amount);
                break;
            case RequestKind::Put:
            case RequestKind::MultipartPut:
                capture->checkPut(amount);
                break;
            case RequestKind::Copy:
                capture->checkCopy(amount);
                break;
            case RequestKind::Delete:
                capture->checkDelete(amount);
                break;
            case RequestKind::DownloadBytes:
                capture->checkDownloadBytes(amount);
                break;
            }
        };
        const auto recordCapture = [&](ScopedS3RequestUsageCapture* capture) {
            switch (kind) {
            case RequestKind::List:
                capture->recordList(amount);
                break;
            case RequestKind::Head:
                capture->recordHead(amount);
                break;
            case RequestKind::Get:
                capture->recordGet(amount);
                break;
            case RequestKind::Put:
            case RequestKind::MultipartPut:
                capture->recordPut(amount);
                break;
            case RequestKind::Copy:
                capture->recordCopy(amount);
                break;
            case RequestKind::Delete:
                capture->recordDelete(amount);
                break;
            case RequestKind::DownloadBytes:
                capture->recordDownloadBytes(amount);
                break;
            }
        };

        for (auto it = requestUsageCaptures.rbegin(); it != requestUsageCaptures.rend(); ++it) checkCapture(*it);
        // Work beside a pass with a budget of its own neither uses the pass's up nor shows in what the pass did.
        const bool apart = std::ranges::any_of(requestUsageCaptures, [](const ScopedS3RequestUsageCapture* c) {
            return c->counts_ == ScopedS3RequestUsageCapture::Counts::Apart;
        });

        std::scoped_lock lock(metricsMutex_);

        auto bump = [&](uint64_t& current, const std::optional<uint64_t>& limit, const char* label) {
            if (limit && current + amount > *limit) {
                metrics_.budget_exceeded = true;
                metrics_.budget_exceeded_reason = fmt::format("S3 request budget exceeded for {}", label);
                throw RequestBudgetExceeded(metrics_.budget_exceeded_reason, label);
            }
            current += amount;
        };

        if (!apart) switch (kind) {
        case RequestKind::List:
            bump(metrics_.list_requests, requestBudget_ ? requestBudget_->max_list_requests : std::optional<uint64_t>{}, "LIST");
            break;
        case RequestKind::Head:
            bump(metrics_.head_requests, requestBudget_ ? requestBudget_->max_head_requests : std::optional<uint64_t>{}, "HEAD");
            break;
        case RequestKind::Get:
            bump(metrics_.get_requests, requestBudget_ ? requestBudget_->max_get_requests : std::optional<uint64_t>{}, "GET");
            break;
        case RequestKind::Put:
        case RequestKind::MultipartPut:
            recordPutRequests(kind, amount);
            break;
        case RequestKind::Copy:
            bump(metrics_.copy_requests, requestBudget_ ? requestBudget_->max_copy_requests : std::optional<uint64_t>{}, "COPY");
            break;
        case RequestKind::Delete:
            bump(metrics_.delete_requests, requestBudget_ ? requestBudget_->max_delete_requests : std::optional<uint64_t>{}, "DELETE");
            break;
        case RequestKind::DownloadBytes:
            bump(metrics_.downloaded_bytes, requestBudget_ ? requestBudget_->max_downloaded_bytes : std::optional<uint64_t>{}, "downloaded bytes");
            break;
        }

        for (auto* capture : requestUsageCaptures) recordCapture(capture);

        // The vault's local usage ledger (cost estimates for file recovery); never throws.
        if (const auto remote = usageRemote(); remote.vault_id != 0) {
            using recovery::usage::Request;
            switch (kind) {
            case RequestKind::List: recovery::usage::noteRequest(remote, Request::List, amount); break;
            case RequestKind::Head: recovery::usage::noteRequest(remote, Request::Head, amount); break;
            case RequestKind::Get: recovery::usage::noteRequest(remote, Request::Get, amount); break;
            case RequestKind::Put:
            case RequestKind::MultipartPut: recovery::usage::noteRequest(remote, Request::Put, amount); break;
            case RequestKind::Copy: recovery::usage::noteRequest(remote, Request::Copy, amount); break;
            case RequestKind::Delete: recovery::usage::noteRequest(remote, Request::Delete, amount); break;
            case RequestKind::DownloadBytes: recovery::usage::noteDownloadedBytes(remote, amount); break;
            }
        }
    }

    void Controller::recordUploadBytes(const uint64_t amount) const {
        if (amount == 0) return;
        {
            std::scoped_lock lock(metricsMutex_);
            metrics_.uploaded_bytes += amount;
        }
        for (auto* capture : requestUsageCaptures) capture->recordUploadBytes(amount);
        if (const auto remote = usageRemote(); remote.vault_id != 0) recovery::usage::noteUploadedBytes(remote, amount);
    }

    void Controller::deleteObject(const fs::path& key) const {
        enforceRequestPolicy(RequestOp::Delete, key.string());
        recordRequest(RequestKind::Delete);

        const CurlEasy tmpHandle;
        const auto [canonical, url] = constructPaths(static_cast<CURL*>(tmpHandle), key);

        const std::string payloadHash = sha256Hex("");
        const SList hdrs = makeSigHeaders("DELETE", canonical, payloadHash);

        HttpResponse resp = performCurl([&](CURL* h){
            curl_easy_setopt(h, CURLOPT_URL, url.c_str());
            curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, "DELETE");
            curl_easy_setopt(h, CURLOPT_HTTPHEADER, hdrs.get());
        });

        if (resp.curl == CURLE_ABORTED_BY_CALLBACK) curl::http::throwIfCancelled();
        if (isNoSuchKeyDeleteResponse(resp)) {
            log::Registry::cloud()->warn(
                "[S3Provider] deleteObject confirmed object is already absent: key={} HTTP={} Response:\n{}",
                key.string(),
                resp.http,
                resp.body);
            throw ObjectNotFound(fmt::format("Object not found in upstream S3 during delete: {}", key.string()),
                                 reasons::ofAnswer(resp.http, resp.body, resp.hdr));
        }

        if (!resp.ok()) log::Registry::cloud()->error(
            "[S3Provider] deleteObject failed: CURL={} HTTP={} Response:\n{}",
            resp.curl, resp.http, resp.body
        );

        if (!resp.ok()) throw diag::Error(
            reasons::of(resp.curl, resp.http, resp.body, resp.hdr),
            fmt::format("Failed to delete object from S3 (HTTP {}): {}", resp.http, resp.body));
    }

    ObjectKeyPage Controller::listObjectKeysPage(const std::string& continuationToken, const unsigned int maxKeys) const {
        enforceRequestPolicy(RequestOp::List, {});
        recordRequest(RequestKind::List);

        const CurlEasy handle;
        auto* curl = static_cast<CURL*>(handle);
        if (!curl) throw std::runtime_error("listObjectKeysPage: curl_easy_init failed");

        std::ostringstream uri;
        uri << "/" << bucket_ << "?list-type=2&max-keys=" << std::clamp(maxKeys, 1u, 1000u);
        if (!continuationToken.empty()) {
            char* escaped = curl_easy_escape(curl, continuationToken.c_str(), static_cast<int>(continuationToken.size()));
            if (!escaped) throw std::runtime_error("listObjectKeysPage: cannot escape the continuation token");
            uri << "&continuation-token=" << escaped;
            curl_free(escaped);
        }

        const std::string uriStr = uri.str();
        const std::string url = apiKey_->endpoint + uriStr;
        const std::string payloadHash = "UNSIGNED-PAYLOAD";
        auto hdrMap = buildHeaderMap(payloadHash);
        const std::string authHeader = buildAuthorizationHeader(apiKey_, "GET", uriStr, hdrMap, payloadHash);

        HeaderList headers;
        headers.add("Authorization: " + authHeader);
        for (const auto& [k, v] : hdrMap) headers.add(k + ": " + v);

        std::string response, answered;
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers.list);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, writeToString);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, writeToString);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, &answered);

        const CURLcode res = curl_easy_perform(curl);
        long http = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http);
        if (res != CURLE_OK || http != 200)
            throw diag::Error(reasons::of(res, http, response, answered),
                              fmt::format("ListObjectsV2 failed (CURL {}, HTTP {}): {}", static_cast<int>(res), http,
                                          aws::redactSignedEcho(response).substr(0, 512)));

        pugi::xml_document doc;
        if (!doc.load_string(response.c_str()))
            throw diag::Error(diag::Code::S3BadAnswer, "ListObjectsV2 returned a response that is not XML");
        const auto result = doc.child("ListBucketResult");
        if (!result) throw diag::Error(diag::Code::S3BadAnswer, "ListObjectsV2 response has no ListBucketResult");

        ObjectKeyPage page;
        for (const auto contents : result.children("Contents")) {
            const auto key = std::string(contents.child_value("Key"));
            if (key.empty()) continue;
            page.keys.push_back(key);
            ObjectVersionInfo info;
            info.key = key;
            info.etag = contents.child_value("ETag");
            info.size = std::strtoull(contents.child_value("Size"), nullptr, 10);
            info.is_latest = true;
            if (const std::string storageClass = contents.child_value("StorageClass"); !storageClass.empty())
                info.storage_class = storageClass;
            int y = 0, mo = 0, d = 0, h = 0, mi = 0, sec = 0;
            if (std::sscanf(contents.child_value("LastModified"), "%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &sec) == 6) {
                std::tm tm{};
                tm.tm_year = y - 1900;
                tm.tm_mon = mo - 1;
                tm.tm_mday = d;
                tm.tm_hour = h;
                tm.tm_min = mi;
                tm.tm_sec = sec;
                info.last_modified = timegm(&tm);
            }
            page.objects.push_back(std::move(info));
        }
        if (std::string(result.child_value("IsTruncated")) == "true")
            page.next_continuation_token = result.child_value("NextContinuationToken");
        return page;
    }

    // The whole listing (every ListObjectsV2 page's XML, concatenated) or an exception: a failed page (transport
    // error, any non-2xx such as 403 SignatureDoesNotMatch or 503 SlowDown, a cut or unparsable body) throws instead
    // of ending the loop, so callers never mistake a partial listing for the bucket's contents (#246).
    std::u8string Controller::listObjects(const fs::path& prefix) const {
        enforceRequestPolicy(RequestOp::List, prefix.string());
        std::u8string fullXmlResponse;
        std::string continuationToken;
        const std::string prefixStr = prefix.string();

        for (unsigned int page = 1;; ++page) {
            std::vector<std::pair<std::string, std::string>> query{{"list-type", "2"}};
            if (!prefixStr.empty()) query.emplace_back("prefix", prefixStr);
            if (!continuationToken.empty()) query.emplace_back("continuation-token", continuationToken);

            recordRequest(RequestKind::List);
            const auto signedRequest = signObjectRequest("GET", {}, query, {});
            curl::http::Request request;
            request.method = signedRequest.method;
            request.url = signedRequest.url;
            request.headers = signedRequest.headers;
            const auto response = curl::http::perform(request);

            const auto fail = [&](const std::string& why, diag::Reason reason = {.code = diag::Code::S3BadAnswer}) {
                return diag::Error(std::move(reason), fmt::format(
                    "ListObjectsV2 failed for {} prefix '{}' on page {} ({}); the listing is incomplete",
                    bucket_, prefixStr, page, why));
            };
            if (!response.transport_ok) throw fail("transport: " + response.transport_error, reasons::ofFailed(response));
            if (response.status / 100 != 2) {
                std::string code;
                pugi::xml_document error;
                if (!response.body.empty() && error.load_string(response.body.c_str()))
                    code = error.child("Error").child_value("Code");
                throw fail(code.empty() ? fmt::format("HTTP {}", response.status)
                                        : fmt::format("HTTP {} {}", response.status, code), reasons::ofFailed(response));
            }
            if (response.truncated) throw fail("response too large");

            pugi::xml_document doc;
            if (!doc.load_string(response.body.c_str())) throw fail("response is not XML");
            const auto result = doc.child("ListBucketResult");
            if (!result) throw fail("response has no ListBucketResult");

            fullXmlResponse += std::u8string(reinterpret_cast<const char8_t*>(response.body.data()), response.body.size());

            if (std::string_view(result.child_value("IsTruncated")) != "true") break;
            std::string next = result.child_value("NextContinuationToken");
            if (next.empty()) throw fail("truncated page without a continuation token");
            if (next == continuationToken) throw fail("continuation token did not advance");
            continuationToken = std::move(next);
        }

        return fullXmlResponse;
    }

    std::pair<std::string, std::string> Controller::constructPaths(CURL* curl, const fs::path& p, const std::string& query) const {
        const auto escapedKey = escapeKeyPreserveSlashes(curl, p);
        const auto canonicalPath = "/" + bucket_ + "/" + escapedKey + query;
        const auto url = apiKey_->endpoint + canonicalPath;
        return {canonicalPath, url};
    }
}
