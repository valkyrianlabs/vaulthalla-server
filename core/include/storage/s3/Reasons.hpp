#pragma once

#include "diag/Reason.hpp"
#include "storage/s3/curl/Http.hpp"

#include <curl/curl.h>

#include <string>
#include <string_view>

// Why a request to a provider failed, from what it answered or from what curl reports: the one place that reads S3 error codes, HTTP
// statuses and curl codes for the typed failure (diag/Reason.hpp).
namespace vh::storage::s3::reasons {

// `body`: the error document (its <Code> and <RequestId>), or what there is of it. `headers`: raw header lines, for the request id
// of an answer without a body (HEAD).
[[nodiscard]] diag::Reason ofAnswer(long status, std::string_view body = {}, const std::string& headers = {});
// An error the provider named in its document, whatever the status (S3 reports some after HTTP 200).
[[nodiscard]] diag::Code ofProviderCode(std::string_view code);   // Code::Unknown: not one of those known here
[[nodiscard]] diag::Reason ofTransport(CURLcode code);

// A request that failed either way.
[[nodiscard]] inline diag::Reason of(const CURLcode code, const long status, const std::string_view body = {},
                                     const std::string& headers = {}) {
    return code == CURLE_OK ? ofAnswer(status, body, headers) : ofTransport(code);
}
[[nodiscard]] diag::Reason ofFailed(const curl::http::Response& response);
// Of this thread's last HEAD, which told its caller of no object: a 404, or an answer it can't be known from.
[[nodiscard]] diag::Reason ofLastHead();

}
