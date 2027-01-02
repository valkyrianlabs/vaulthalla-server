// Version-aware data-plane operations for file recovery (.claude/context/recovery.md, "Provider versioning"):
// ListObjectVersions, HEAD/GET/COPY ?versionId=, and the per-thread PUT outcome (ETag + x-amz-version-id).
//
// These requests are signed with vl::sigv4::sign (the vl-sigv4 library), whose canonical query is RFC 3986 encoded
// and sorted and is also the query the URL carries: AWS version ids contain '+', '/' and '=', and any difference
// between what is signed and what is sent is a SignatureDoesNotMatch. They go through curl::http (bounded timeouts,
// the test transport).
// Every request is metered by recordRequest before it is sent, which also enforces the protection lock (#237).

#include "aws/Credentials.hpp"
#include "storage/s3/Controller.hpp"
#include "recovery/usage/Ledger.hpp"
#include "storage/s3/Archive.hpp"
#include "storage/s3/curl/Http.hpp"
#include "storage/s3/curl/helpers.hpp"
#include "vault/model/APIKey.hpp"
#include "log/Registry.hpp"
#include "storage/s3/Reasons.hpp"

#include <fmt/format.h>
#include <pugixml.hpp>
#include <vl/sigv4/canonical.hpp>
#include <vl/sigv4/crypto.hpp>
#include <vl/sigv4/signer.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <stdexcept>
#include <string_view>

namespace vh::storage::s3 {
namespace version_detail {

thread_local PutOutcome lastPut;

constexpr std::chrono::seconds kMetadataTimeout{60};
// A CopyObject of up to 5 GiB runs server-side; AWS keeps the connection open (sending whitespace) until it is done.
constexpr std::chrono::seconds kCopyTimeout{15 * 60};

std::string lowerAscii(std::string s) {
    std::ranges::transform(s, s.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

struct EndpointParts {
    std::string scheme;
    std::string host;   // host[:port], as the endpoint has it
};

// "https://s3.us-east-2.amazonaws.com/" → {https, s3.us-east-2.amazonaws.com}. Same host the legacy signer uses.
EndpointParts endpointParts(const std::string& endpoint) {
    EndpointParts out{"https", endpoint};
    if (const auto sep = endpoint.find("://"); sep != std::string::npos) {
        out.scheme = endpoint.substr(0, sep);
        out.host = endpoint.substr(sep + 3);
    }
    if (const auto slash = out.host.find('/'); slash != std::string::npos) out.host.resize(slash);
    if (out.host.empty()) throw std::invalid_argument("S3 endpoint has no host");
    return out;
}

// "2009-10-12T17:50:30.000Z" (ListObjectVersions LastModified).
std::optional<std::time_t> parseIsoTime(const std::string& value) {
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0;
    if (std::sscanf(value.c_str(), "%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &s) != 6) return std::nullopt;
    std::tm tm{};
    tm.tm_year = y - 1900;
    tm.tm_mon = mo - 1;
    tm.tm_mday = d;
    tm.tm_hour = h;
    tm.tm_min = mi;
    tm.tm_sec = s;
    return timegm(&tm);
}

struct S3ErrorBody {
    std::string code;
    std::string message;
};

// <Error><Code>…</Code><Message>…</Message></Error>, or empty when the body is something else.
S3ErrorBody parseErrorBody(const std::string& body) {
    S3ErrorBody out;
    pugi::xml_document doc;
    if (body.empty() || !doc.load_string(body.c_str())) return out;
    const auto error = doc.child("Error");
    if (!error) return out;
    out.code = error.child_value("Code");
    out.message = error.child_value("Message");
    if (out.code.empty()) out.code = "UnknownError";
    return out;
}

std::string describe(const curl::http::Response& response) {
    if (!response.transport_ok) return "transport: " + response.transport_error;
    const auto error = parseErrorBody(response.body);
    if (!error.code.empty()) return fmt::format("HTTP {} {}: {}", response.status, error.code, error.message);
    return fmt::format("HTTP {}", response.status);
}

// Request = Controller::SignedObjectRequest (deduced: the type is protected).
template <class Request>
curl::http::Response send(const Request& request, const std::chrono::seconds timeout) {
    curl::http::Request http;
    http.method = request.method;
    http.url = request.url;
    http.headers = request.headers;
    http.timeout = timeout;
    auto response = curl::http::perform(http);
    if (response.curl_code == CURLE_ABORTED_BY_CALLBACK) curl::http::throwIfCancelled();
    return response;
}

void requireVersionId(const std::string& versionId, const std::string& key) {
    if (versionId.empty()) throw std::invalid_argument("S3 version id is empty for " + key);
}

}

// "Wed, 12 Oct 2009 17:50:00 GMT" (HTTP Last-Modified, RFC 7231 IMF-fixdate). Locale-independent.
std::optional<std::time_t> parseHttpDate(const std::string& value) {
    static constexpr std::string_view kMonths[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                                   "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    char month[4] = {};
    int d = 0, y = 0, h = 0, mi = 0, s = 0;
    const auto comma = value.find(',');
    const auto rest = comma == std::string::npos ? value : value.substr(comma + 1);
    if (std::sscanf(rest.c_str(), " %d %3s %d %d:%d:%d", &d, month, &y, &h, &mi, &s) != 6) return std::nullopt;
    int mon = -1;
    for (int i = 0; i < 12; ++i)
        if (kMonths[i] == month) mon = i;
    if (mon < 0) return std::nullopt;
    std::tm tm{};
    tm.tm_year = y - 1900;
    tm.tm_mon = mon;
    tm.tm_mday = d;
    tm.tm_hour = h;
    tm.tm_min = mi;
    tm.tm_sec = s;
    return timegm(&tm);
}

// ---- PUT outcome ---------------------------------------------------------------------------------------------------

PutOutcome Controller::lastPutOutcome() noexcept { return version_detail::lastPut; }

void Controller::resetLastPutOutcome() noexcept {
    version_detail::lastPut.etag.clear();
    version_detail::lastPut.version_id.reset();
    version_detail::lastPut.checksum = false;
}

void Controller::recordPutOutcomeForTesting(PutOutcome outcome) noexcept { version_detail::lastPut = std::move(outcome); }

void Controller::recordPutResponse(const std::string& rawHeaders, const std::optional<std::string>& bodyEtag) {
    PutOutcome outcome;
    if (bodyEtag) outcome.etag = *bodyEtag;
    else if (auto etag = curl::lastHeaderValue(rawHeaders, "etag")) outcome.etag = std::move(*etag);
    outcome.version_id = curl::lastHeaderValue(rawHeaders, "x-amz-version-id");
    const auto encryption = curl::lastHeaderValue(rawHeaders, "x-amz-server-side-encryption");
    outcome.checksum = (!encryption || *encryption == "AES256") &&
                       !curl::lastHeaderValue(rawHeaders, "x-amz-server-side-encryption-customer-algorithm");
    version_detail::lastPut = std::move(outcome);
}

// ---- signing -------------------------------------------------------------------------------------------------------

Controller::SignedObjectRequest Controller::signObjectRequest(
    const std::string& method, const std::string& key,
    const std::vector<std::pair<std::string, std::string>>& query,
    const std::map<std::string, std::string>& headers,
    const std::string& payloadHash) const {
    const auto endpoint = version_detail::endpointParts(apiKey_->endpoint);
    const vl::sigv4::Request request{
        .method = method,
        .host = endpoint.host,
        .path = "/" + bucket_ + (key.empty() ? std::string{} : "/" + key),
        .query = query,
        .headers = vl::sigv4::HeaderList(headers.begin(), headers.end()),
        .payload_hash = payloadHash,
    };
    const auto signedRequest = vl::sigv4::sign(request, aws::credentialsFor(*apiKey_).get(), apiKey_->region, "s3",
                                               vl::sigv4::Clock::now());

    SignedObjectRequest out;
    out.method = method;
    out.url = endpoint.scheme + "://" + endpoint.host + signedRequest.encoded_path +
              (signedRequest.query_string.empty() ? std::string{} : "?" + signedRequest.query_string);
    for (const auto& [name, value] : signedRequest.headers)
        if (name != "host") out.headers.emplace_back(name, value);   // curl derives Host from the URL
    out.canonical_request = signedRequest.canonical_request;
    return out;
}

// ---- ListObjectVersions --------------------------------------------------------------------------------------------

ObjectVersionPage Controller::listObjectVersionsPage(const std::string& prefix, const std::string& keyMarker,
                                                     const std::string& versionIdMarker,
                                                     const unsigned int maxKeys) const {
    enforceRequestPolicy(RequestOp::ListVersions, prefix);
    if (!versionIdMarker.empty() && keyMarker.empty())
        throw std::invalid_argument("ListObjectVersions: a version-id-marker needs a key-marker");

    std::vector<std::pair<std::string, std::string>> query{
        {"versions", ""},
        {"max-keys", std::to_string(std::clamp(maxKeys, 1u, 1000u))},
    };
    if (!prefix.empty()) query.emplace_back("prefix", prefix);
    if (!keyMarker.empty()) query.emplace_back("key-marker", keyMarker);
    if (!versionIdMarker.empty()) query.emplace_back("version-id-marker", versionIdMarker);

    {
        const vh::recovery::usage::ScopedRequestTag tag(vh::recovery::usage::RequestTag::VersionList);
        recordRequest(RequestKind::List);
    }
    const auto response = version_detail::send(signObjectRequest("GET", {}, query, {}), version_detail::kMetadataTimeout);
    if (response.transport_ok && !response.ok() && !response.truncated &&
        (response.status == 501 || version_detail::parseErrorBody(response.body).code == "NotImplemented"))
        throw VersionListingUnsupported(fmt::format("ListObjectVersions is not implemented by {} ({})", bucket_,
                                                    version_detail::describe(response)), reasons::ofFailed(response));
    if (!response.ok() || response.truncated)
        throw diag::Error(reasons::ofFailed(response), fmt::format("ListObjectVersions failed for {} prefix '{}' ({})", bucket_, prefix,
                                             response.truncated ? "response too large" : version_detail::describe(response)));

    pugi::xml_document doc;
    if (!doc.load_string(response.body.c_str()))
        throw diag::Error(diag::Code::S3BadAnswer, "ListObjectVersions returned a response that is not XML");
    const auto root = doc.child("ListVersionsResult");
    if (!root) {
        const auto error = version_detail::parseErrorBody(response.body);
        throw diag::Error(reasons::ofAnswer(response.status, response.body), error.code.empty()
                                     ? std::string("ListObjectVersions response has no ListVersionsResult")
                                     : fmt::format("ListObjectVersions failed ({}): {}", error.code, error.message));
    }

    ObjectVersionPage page;
    for (const auto node : root.children()) {
        const std::string_view name = node.name();
        const bool marker = name == "DeleteMarker";
        if (!marker && name != "Version") continue;
        ObjectVersionInfo info;
        info.key = node.child_value("Key");
        info.version_id = node.child_value("VersionId");
        info.is_latest = std::string_view(node.child_value("IsLatest")) == "true";
        info.last_modified = version_detail::parseIsoTime(node.child_value("LastModified"));
        info.delete_marker = marker;
        if (!marker) {
            info.etag = node.child_value("ETag");
            info.size = std::strtoull(node.child_value("Size"), nullptr, 10);
            if (const std::string storageClass = node.child_value("StorageClass"); !storageClass.empty())
                info.storage_class = storageClass;
        }
        if (info.key.empty() || info.version_id.empty())
            throw diag::Error(diag::Code::S3BadAnswer, "ListObjectVersions returned an entry without a key or version id");
        page.versions.push_back(std::move(info));
    }

    page.truncated = std::string_view(root.child_value("IsTruncated")) == "true";
    if (page.truncated) {
        page.next_key_marker = root.child_value("NextKeyMarker");
        page.next_version_id_marker = root.child_value("NextVersionIdMarker");
        // Never hand back a page the caller can't continue from: that would silently drop the rest of the listing.
        if (page.next_key_marker.empty())
            throw diag::Error(diag::Code::S3BadAnswer, "ListObjectVersions is truncated but names no NextKeyMarker");
    }
    return page;
}

// ---- HEAD ?versionId= ----------------------------------------------------------------------------------------------

std::optional<ObjectVersionHead> Controller::headObjectVersion(const std::string& key, const std::string& versionId) const {
    enforceRequestPolicy(RequestOp::HeadVersion, key);
    version_detail::requireVersionId(versionId, key);
    recordRequest(RequestKind::Head);

    const auto response = version_detail::send(signObjectRequest("HEAD", key, {{"versionId", versionId}}, {}),
                                                version_detail::kMetadataTimeout);
    // The same per-thread HEAD outcome getHeadObject sets (its storage lives in meta.cpp).
    recordHeadOutcomeForTesting({.performed = true, .transport_ok = response.transport_ok, .http_status = response.status,
                                  .why = response.ok() ? diag::Reason{} : reasons::ofFailed(response)});

    if (!response.transport_ok)
        throw diag::Error(reasons::ofFailed(response), fmt::format("S3 HEAD {}@{} failed: {}", key, versionId, response.transport_error));
    if (response.status == 404) return std::nullopt;

    const bool deleteMarker = version_detail::lowerAscii(response.header("x-amz-delete-marker").value_or("")) == "true";
    // AWS answers HEAD ?versionId= of a delete marker with 405 MethodNotAllowed + x-amz-delete-marker: true.
    if (!(response.ok() || (response.status == 405 && deleteMarker)))
        throw diag::Error(reasons::ofFailed(response), fmt::format("S3 HEAD {}@{} failed ({})", key, versionId, version_detail::describe(response)));

    ObjectVersionHead head;
    head.delete_marker = deleteMarker;
    head.version_id = response.header("x-amz-version-id").value_or(versionId);
    if (const auto lastModified = response.header("last-modified"))
        head.last_modified = parseHttpDate(*lastModified);
    if (deleteMarker) return head;

    head.etag = response.header("etag").value_or("");
    head.content_length = std::strtoull(response.header("content-length").value_or("0").c_str(), nullptr, 10);
    head.storage_class = response.header("x-amz-storage-class");
    static constexpr std::string_view kMetaPrefix = "x-amz-meta-";
    for (const auto& [name, value] : response.headers) {
        auto lower = version_detail::lowerAscii(name);
        if (lower.starts_with(kMetaPrefix)) head.metadata[lower.substr(kMetaPrefix.size())] = value;
    }
    // Object Lock: present only when the bucket has it and the key may read it.
    if (const auto mode = response.header("x-amz-object-lock-mode"); mode && !mode->empty())
        head.object_lock_mode = *mode;
    if (const auto until = response.header("x-amz-object-lock-retain-until-date"))
        head.retain_until = version_detail::parseIsoTime(*until);
    head.legal_hold = version_detail::lowerAscii(response.header("x-amz-object-lock-legal-hold").value_or("")) == "on";
    return head;
}

// ---- DELETE ?versionId= --------------------------------------------------------------------------------------------

void Controller::deleteObjectVersion(const std::string& key, const std::string& versionId) const {
    enforceRequestPolicy(RequestOp::DeleteVersion, key);
    version_detail::requireVersionId(versionId, key);
    if (key.empty()) throw std::invalid_argument("S3 delete needs a key");
    recordRequest(RequestKind::Delete);

    const auto response = version_detail::send(
        signObjectRequest("DELETE", key, {{"versionId", versionId}}, {}, vl::sigv4::sha256Hex("")),
        version_detail::kMetadataTimeout);
    if (!response.transport_ok)
        throw diag::Error(reasons::ofFailed(response), fmt::format("S3 DELETE {}@{} failed: {}", key, versionId, response.transport_error));
    if (response.ok() || response.status == 404) return;   // gone either way (S3 answers 204 for a missing version)
    const auto error = version_detail::parseErrorBody(response.body);
    if (response.status >= 400 && response.status < 500)
        throw DeleteRefused(fmt::format("S3 refused DELETE {}@{} ({})", key, versionId, version_detail::describe(response)),
                            error.code.empty() ? std::to_string(response.status) : error.code, response.status,
                            reasons::ofFailed(response));
    throw diag::Error(reasons::ofFailed(response), fmt::format("S3 DELETE {}@{} failed ({})", key, versionId, version_detail::describe(response)));
}

// ---- CopyObject ?versionId= ----------------------------------------------------------------------------------------

CopyResult Controller::copyObjectVersion(const std::string& sourceKey, const std::string& sourceVersionId,
                                         const std::string& destKey, const uint64_t sourceSize,
                                         const RequestOptions& options,
                                         const std::optional<std::string>& ifSourceMatchEtag) const {
    resetLastPutOutcome();
    enforceRequestPolicy(RequestOp::Copy, sourceKey, &options, destKey);
    version_detail::requireVersionId(sourceVersionId, sourceKey);
    // Copying a version onto its key is how a provider version is restored.
    const vh::recovery::usage::ScopedRequestTag tag(vh::recovery::usage::RequestTag::VersionRestore);
    return copyObject(sourceKey, sourceVersionId, destKey, sourceSize, options, ifSourceMatchEtag);
}

CopyResult Controller::rewriteObject(const std::string& key, const uint64_t size, const RequestOptions& options,
                                     const std::string& ifMatchEtag) const {
    resetLastPutOutcome();
    enforceRequestPolicy(RequestOp::Copy, key, &options, key);
    if (ifMatchEtag.empty()) throw std::invalid_argument("rewriting an object needs its ETag: " + key);
    return copyObject(key, std::nullopt, key, size, options, ifMatchEtag);
}

CopyResult Controller::copyObject(const std::string& sourceKey, const std::optional<std::string>& sourceVersionId,
                                  const std::string& destKey, const uint64_t sourceSize, const RequestOptions& options,
                                  const std::optional<std::string>& ifSourceMatchEtag) const {
    if (sourceKey.empty() || destKey.empty()) throw std::invalid_argument("S3 copy needs a source and a destination key");
    const auto source = sourceVersionId ? sourceKey + "@" + *sourceVersionId : sourceKey;
    if (sourceSize > MAX_SINGLE_COPY_BYTES)
        throw ObjectTooLargeForCopy(fmt::format("S3 object {} is {} bytes; a single CopyObject copies at most {} bytes",
                                                source, sourceSize, MAX_SINGLE_COPY_BYTES));

    std::map<std::string, std::string> headers;
    applyRequestOptions(headers, options, false);   // storage class etc.; never replacement metadata (COPY keeps it)
    headers["x-amz-copy-source"] = "/" + bucket_ + "/" + vl::sigv4::uriEncode(sourceKey, false) +
                                   (sourceVersionId ? "?versionId=" + vl::sigv4::uriEncode(*sourceVersionId, true)
                                                    : std::string{});
    headers["x-amz-metadata-directive"] = "COPY";
    if (ifSourceMatchEtag) headers["x-amz-copy-source-if-match"] = *ifSourceMatchEtag;

    recordRequest(RequestKind::Copy);
    const auto response = version_detail::send(signObjectRequest("PUT", destKey, {}, headers, vl::sigv4::sha256Hex("")),
                                                version_detail::kCopyTimeout);

    const auto error = version_detail::parseErrorBody(response.body);
    if (response.transport_ok && response.status == 404)
        throw ObjectNotFound(fmt::format("S3 copy source {} not found ({})", source,
                                         error.code.empty() ? "404" : error.code), reasons::ofFailed(response));
    if (response.transport_ok && response.status == 412)
        throw ConditionalRequestFailed(fmt::format("S3 copy source {} no longer matches {}", source,
                                                   ifSourceMatchEtag.value_or("")), reasons::ofFailed(response));
    if (response.transport_ok)
        if (const auto archived = archive::archivedClassOf(response.status, response.body))
            throw archive::refused(*archived, source);
    if (!response.ok() || response.truncated)
        throw diag::Error(reasons::ofFailed(response), fmt::format("S3 copy {} → {} failed ({})", source, destKey,
                                             version_detail::describe(response)));
    // A copy can fail after S3 has answered 200: the error is then the body.
    if (!error.code.empty())
        throw diag::Error(reasons::ofFailed(response), fmt::format("S3 copy {} → {} failed after HTTP 200 ({}): {}", source, destKey,
                                             error.code, error.message));

    pugi::xml_document doc;
    const auto result = doc.load_string(response.body.c_str()) ? doc.child("CopyObjectResult") : pugi::xml_node{};
    if (!result) throw diag::Error(diag::Code::S3BadAnswer, fmt::format("S3 copy {} → {} returned no CopyObjectResult", source, destKey));

    CopyResult out;
    out.etag = result.child_value("ETag");
    out.version_id = response.header("x-amz-version-id");
    version_detail::lastPut = {.etag = out.etag, .version_id = out.version_id};
    log::Registry::cloud()->debug("[S3Provider] copied {} → {} (version {})", source, destKey,
                                  out.version_id.value_or("-"));
    return out;
}

}
