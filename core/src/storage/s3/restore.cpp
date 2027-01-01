// RestoreObject: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html

#include "storage/s3/Controller.hpp"
#include "storage/s3/curl/Http.hpp"
#include "log/Redact.hpp"
#include "log/Registry.hpp"
#include "storage/s3/Reasons.hpp"

#include <fmt/format.h>
#include <pugixml.hpp>
#include <vl/sigv4/crypto.hpp>

#include <chrono>
#include <stdexcept>
#include <string>
#include <string_view>

namespace vh::storage::s3 {

RestoreAnswer Controller::restoreObject(const std::string& key, const RestoreOptions& options) const {
    enforceRequestPolicy(RequestOp::Restore, key);
    if (key.empty()) throw std::invalid_argument("S3 restore needs a key");
    if (options.days && *options.days == 0) throw std::invalid_argument("S3 restore needs at least one day");

    const auto body = fmt::format(
        "<RestoreRequest xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{}<GlacierJobParameters><Tier>{}</Tier>"
        "</GlacierJobParameters></RestoreRequest>",
        options.days ? fmt::format("<Days>{}</Days>", *options.days) : std::string{},
        options.bulk ? "Bulk" : "Standard");

    recordRequest(RequestKind::Put);
    const auto signedRequest = signObjectRequest("POST", key, {{"restore", ""}}, {{"content-type", "application/xml"}},
                                                 vl::sigv4::sha256Hex(body));
    curl::http::Request http;
    http.method = signedRequest.method;
    http.url = signedRequest.url;
    http.headers = signedRequest.headers;
    http.body = body;
    http.timeout = std::chrono::seconds(60);
    const auto response = curl::http::perform(http);

    if (!response.transport_ok)
        throw diag::Error(reasons::ofFailed(response), fmt::format("S3 restore of {} failed (transport: {})", key, response.transport_error));
    if (response.status == 202) return RestoreAnswer::Requested;
    if (response.status == 200) return RestoreAnswer::Extended;

    pugi::xml_document doc;
    const auto error = doc.load_string(response.body.c_str()) ? doc.child("Error") : pugi::xml_node{};
    const std::string code = error.child_value("Code");
    if (response.status == 409 && code == "RestoreAlreadyInProgress") return RestoreAnswer::InProgress;
    if (response.status == 403 && (code == "ObjectAlreadyInActiveTierError" || code == "InvalidObjectState"))
        return RestoreAnswer::NotArchived;
    if (response.status == 404) throw ObjectNotFound(fmt::format("S3 object {} not found", key), reasons::ofFailed(response));

    const auto why = fmt::format("HTTP {}{}{}", response.status, code.empty() ? "" : " " + code,
                                 code.empty() ? std::string{} : std::string(": ") + error.child_value("Message"));
    log::Registry::cloud()->warn("[S3Provider] restore of {} refused: {}", log::path(key), why);
    if (response.status == 400 || response.status == 403 || response.status == 501)
        throw RestoreRefused(why + (code == "AccessDenied" ? " (the bucket's credentials need s3:RestoreObject)" : ""),
                             code, reasons::ofFailed(response));
    throw diag::Error(reasons::ofFailed(response), fmt::format("S3 restore of {} failed ({})", key, why));
}

}
