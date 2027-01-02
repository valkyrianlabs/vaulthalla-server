#include "storage/s3/Reasons.hpp"
#include "storage/s3/Controller.hpp"
#include "storage/s3/curl/helpers.hpp"

#include <algorithm>
#include <array>

namespace vh::storage::s3::reasons {

namespace {

using diag::Code;

struct Meaning {
    std::string_view provider_code;
    Code code;
};

// https://docs.aws.amazon.com/AmazonS3/latest/API/ErrorResponses.html, and what B2, R2, MinIO and Wasabi add.
constexpr auto kMeanings = std::to_array<Meaning>({
    {"AccessDenied", Code::S3AccessDenied},
    {"AccountProblem", Code::S3AccessDenied},
    {"AllAccessDisabled", Code::S3AccessDenied},
    {"Forbidden", Code::S3AccessDenied},
    {"InvalidAccessKeyId", Code::S3BadCredentials},
    {"InvalidSecurity", Code::S3BadCredentials},
    {"InvalidToken", Code::S3BadCredentials},
    {"SignatureDoesNotMatch", Code::S3BadCredentials},
    {"Unauthorized", Code::S3BadCredentials},
    {"ExpiredToken", Code::S3ExpiredCredentials},
    {"TokenRefreshRequired", Code::S3ExpiredCredentials},
    {"RequestExpired", Code::S3ClockSkew},
    {"RequestTimeTooSkewed", Code::S3ClockSkew},
    {"AuthorizationHeaderMalformed", Code::S3WrongRegion},
    {"IllegalLocationConstraintException", Code::S3WrongRegion},
    {"IncorrectEndpoint", Code::S3WrongRegion},
    {"InvalidRegionName", Code::S3WrongRegion},
    {"PermanentRedirect", Code::S3WrongRegion},
    {"Redirect", Code::S3WrongRegion},
    {"TemporaryRedirect", Code::S3WrongRegion},
    {"InvalidBucketName", Code::S3NoSuchBucket},
    {"NoSuchBucket", Code::S3NoSuchBucket},
    {"NoSuchKey", Code::S3NoSuchKey},
    {"NoSuchVersion", Code::S3NoSuchKey},
    {"ConditionalRequestConflict", Code::S3Changed},
    {"NoSuchUpload", Code::S3Changed},
    {"OperationAborted", Code::S3Changed},
    {"PreconditionFailed", Code::S3Changed},
    {"InvalidObjectState", Code::S3Archived},
    {"ObjectNotInActiveTierError", Code::S3Archived},
    {"RequestLimitExceeded", Code::S3SlowDown},
    {"SlowDown", Code::S3SlowDown},
    {"SlowDownRead", Code::S3SlowDown},
    {"SlowDownWrite", Code::S3SlowDown},
    {"Throttling", Code::S3SlowDown},
    {"ThrottlingException", Code::S3SlowDown},
    {"TooManyRequests", Code::S3SlowDown},
    {"CapExceeded", Code::S3QuotaExceeded},
    {"QuotaExceeded", Code::S3QuotaExceeded},
    {"TooManyBuckets", Code::S3QuotaExceeded},
    {"XMinioAdminBucketQuotaExceeded", Code::S3QuotaExceeded},
    {"XMinioStorageFull", Code::S3QuotaExceeded},
    {"EntityTooLarge", Code::S3TooLarge},
    {"InternalError", Code::S3Unavailable},
    {"ServiceUnavailable", Code::S3Unavailable},
    {"RequestTimeout", Code::S3RequestTimeout},
    {"NotImplemented", Code::S3Unsupported},
    {"NotSupported", Code::S3Unsupported},
    {"BadDigest", Code::IntegrityMismatch},
    {"XAmzContentSHA256Mismatch", Code::IntegrityMismatch},
});

Code ofStatus(const long status) {
    switch (status) {
    case 301:
    case 302:
    case 307:
    case 308: return Code::S3WrongRegion;
    case 401: return Code::S3BadCredentials;
    case 403: return Code::S3AccessDenied;
    case 404: return Code::S3NoSuchKey;
    case 408: return Code::S3RequestTimeout;
    case 409:
    case 412: return Code::S3Changed;
    case 413: return Code::S3TooLarge;
    case 429: return Code::S3SlowDown;
    case 501: return Code::S3Unsupported;
    case 507: return Code::S3QuotaExceeded;
    default: break;
    }
    if (status >= 500) return Code::S3Unavailable;
    if (status >= 400) return Code::S3Rejected;
    return Code::S3BadAnswer;   // success, with something in it that can't be used
}

// Of an error document that may have been cut short, which a parser wouldn't take.
std::string_view element(const std::string_view body, const std::string_view open, const std::string_view close) {
    const auto at = body.find(open);
    if (at == std::string_view::npos) return {};
    const auto from = at + open.size();
    const auto to = body.find(close, from);
    return to == std::string_view::npos ? std::string_view{} : body.substr(from, to - from);
}

}

diag::Code ofProviderCode(const std::string_view code) {
    const auto it = std::ranges::find(kMeanings, code, &Meaning::provider_code);
    return it == kMeanings.end() ? Code::Unknown : it->code;
}

diag::Reason ofAnswer(const long status, const std::string_view body, const std::string& headers) {
    const auto named = element(body, "<Code>", "</Code>");
    auto request = std::string(element(body, "<RequestId>", "</RequestId>"));
    if (request.empty() && !headers.empty()) request = curl::lastHeaderValue(headers, "x-amz-request-id").value_or("");
    auto code = ofProviderCode(named);
    if (code == Code::Unknown) code = ofStatus(status);
    std::string region;
    if (code == Code::S3WrongRegion) {
        region = element(body, "<Region>", "</Region>");   // AuthorizationHeaderMalformed names it, a redirect has the header
        if (region.empty() && !headers.empty()) region = curl::lastHeaderValue(headers, "x-amz-bucket-region").value_or("");
    }
    diag::Reason reason{.code = code, .upstream = diag::upstream(status, named, request, region)};
    if (code == Code::IntegrityMismatch) reason.retryable = true;   // what arrived there isn't what was sent
    return reason;
}

diag::Reason ofTransport(const CURLcode code) {
    switch (code) {
    case CURLE_OK:
    case CURLE_ABORTED_BY_CALLBACK: return {};
    case CURLE_COULDNT_RESOLVE_HOST:
    case CURLE_COULDNT_RESOLVE_PROXY: return {.code = Code::NetDns};
    case CURLE_COULDNT_CONNECT: return {.code = Code::NetConnect};
    case CURLE_OPERATION_TIMEDOUT: return {.code = Code::NetTimeout};
    case CURLE_GOT_NOTHING:
    case CURLE_PARTIAL_FILE:
    case CURLE_RECV_ERROR:
    case CURLE_SEND_ERROR:
    case CURLE_HTTP2:
    case CURLE_HTTP2_STREAM: return {.code = Code::NetLost};
    case CURLE_PEER_FAILED_VERIFICATION:
    case CURLE_SSL_CACERT_BADFILE:
    case CURLE_SSL_ISSUER_ERROR: return {.code = Code::NetCertificate};
    case CURLE_SSL_CONNECT_ERROR:
    case CURLE_SSL_CIPHER:
    case CURLE_SSL_SHUTDOWN_FAILED: return {.code = Code::NetTls};
    case CURLE_URL_MALFORMAT:
    case CURLE_UNSUPPORTED_PROTOCOL:
    case CURLE_TOO_MANY_REDIRECTS: return {.code = Code::S3WrongRegion};
    case CURLE_OUT_OF_MEMORY:
    case CURLE_FAILED_INIT: return {.code = Code::SystemResources};
    default: return {.code = Code::NetFailed};
    }
}

diag::Reason ofFailed(const curl::http::Response& response) {
    if (!response.transport_ok)
        return response.curl_code == CURLE_OK ? diag::Reason{.code = Code::NetFailed} : ofTransport(static_cast<CURLcode>(response.curl_code));
    auto reason = ofAnswer(response.status, response.body);
    if (!reason.upstream) return reason;
    const auto orHeader = [&](const std::string& said, const char* name) { return said.empty() ? response.header(name).value_or("") : said; };
    reason.upstream = diag::upstream(response.status, reason.upstream->code, orHeader(reason.upstream->request_id, "x-amz-request-id"),
                                     reason.code == Code::S3WrongRegion ? orHeader(reason.upstream->region, "x-amz-bucket-region") : std::string{});
    return reason;
}

diag::Reason ofLastHead() {
    const auto head = Controller::lastHeadOutcome();
    return head.performed && head.why.code != Code::Unknown ? head.why : diag::Reason{.code = Code::S3NoSuchKey};
}

}
