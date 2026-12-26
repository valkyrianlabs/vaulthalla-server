#include "email/providers/SesProvider.hpp"
#include "email/providers/SesSigning.hpp"

#include "aws/Sessions.hpp"
#include "crypto/secrets/Manager.hpp"
#include "json/Bounded.hpp"

#include <nlohmann/json.hpp>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <vl/sigv4/crypto.hpp>
#include <vl/sigv4/signer.hpp>

#include <algorithm>
#include <chrono>
#include <ctime>
#include <exception>
#include <iomanip>
#include <map>
#include <sstream>
#include <string>
#include <utility>

namespace vh::email::providers {

namespace {

constexpr const char* kSesPath = "/v2/email/outbound-emails";
constexpr const char* kAwsAlgorithm = "AWS4-HMAC-SHA256";
constexpr const char* kAwsService = "ses";

std::string sesSafeSummary(const std::string& value) {
    constexpr std::size_t kMax = 300;
    std::string out = value;
    out.erase(std::remove(out.begin(), out.end(), '\n'), out.end());
    out.erase(std::remove(out.begin(), out.end(), '\r'), out.end());
    if (out.size() > kMax) out = out.substr(0, kMax) + "...";
    return out;
}

std::string sesResponseErrorSummary(const HttpResponse& response) {
    // A signature error echoes the canonical request, session token included.
    const auto body = aws::redactSignedEcho(response.body);
    const auto parsed = vh::bounded_json::tryParse(body);
    if (!parsed.is_discarded()) {
        if (parsed.contains("message") && parsed["message"].is_string())
            return sesSafeSummary(parsed["message"].get<std::string>());
        if (parsed.contains("Message") && parsed["Message"].is_string())
            return sesSafeSummary(parsed["Message"].get<std::string>());
        if (parsed.contains("error") && parsed["error"].is_string())
            return sesSafeSummary(parsed["error"].get<std::string>());
    }

    if (!body.empty()) return sesSafeSummary(body);
    return "HTTP " + std::to_string(response.status);
}

std::string sha256Hex(const std::string& data) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(data.data()), data.size(), hash);

    std::ostringstream out;
    for (const unsigned char c : hash)
        out << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(c);
    return out.str();
}

std::string hmacSha256Raw(const std::string& key, const std::string& data) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char*>(data.data()), data.size(), digest, nullptr);
    return {reinterpret_cast<char*>(digest), SHA256_DIGEST_LENGTH};
}

std::string hmacSha256HexFromRaw(const std::string& rawKey, const std::string& data) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    HMAC(EVP_sha256(), rawKey.data(), static_cast<int>(rawKey.size()),
         reinterpret_cast<const unsigned char*>(data.data()), data.size(), digest, nullptr);

    std::ostringstream out;
    for (const unsigned char c : digest)
        out << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(c);
    return out.str();
}

std::string formatUtcBasic(const char* format, const std::time_t now) {
    std::tm utc{};
    gmtime_r(&now, &utc);

    std::ostringstream out;
    out << std::put_time(&utc, format);
    return out.str();
}

// A configured endpoint may carry a path prefix (a proxy at https://host/aws): the request goes to
// <origin><prefix>/v2/..., so the signed path has to include the prefix too, or SES answers SignatureDoesNotMatch.
struct EndpointParts {
    std::string origin;   // scheme://host[:port]
    std::string host;     // host[:port], the Host header
    std::string prefix;   // "" or "/segment...", no trailing slash
};

EndpointParts splitEndpoint(const std::string& endpoint) {
    const auto scheme = endpoint.find("://");
    const auto hostStart = scheme == std::string::npos ? 0 : scheme + 3;
    const auto slash = endpoint.find('/', hostStart);
    EndpointParts parts;
    parts.origin = endpoint.substr(0, slash);
    parts.host = endpoint.substr(hostStart, slash == std::string::npos ? std::string::npos : slash - hostStart);
    if (slash != std::string::npos) parts.prefix = endpoint.substr(slash);
    return parts;
}

std::string trimTrailingSlashes(std::string value) {
    while (!value.empty() && value.back() == '/') value.pop_back();
    return value;
}

}

detail::SigningResult detail::signAwsV4(
    const std::string& accessKey,
    const std::string& secretKey,
    const std::string& region,
    const std::string& method,
    const std::string& path,
    const std::string& query,
    const std::map<std::string, std::string>& headers,
    const std::string& payload,
    const std::time_t now
) {
    const auto payloadHash = sha256Hex(payload);
    const auto amzDate = formatUtcBasic("%Y%m%dT%H%M%SZ", now);
    const auto dateStamp = formatUtcBasic("%Y%m%d", now);

    std::ostringstream canonicalHeaders;
    std::ostringstream signedHeaders;
    for (auto it = headers.begin(); it != headers.end(); ++it) {
        canonicalHeaders << it->first << ":" << it->second << "\n";
        signedHeaders << it->first;
        if (std::next(it) != headers.end()) signedHeaders << ";";
    }

    std::ostringstream canonicalRequest;
    canonicalRequest << method << "\n"
                     << path << "\n"
                     << query << "\n"
                     << canonicalHeaders.str() << "\n"
                     << signedHeaders.str() << "\n"
                     << payloadHash;

    const auto credentialScope = dateStamp + "/" + region + "/" + kAwsService + "/aws4_request";
    std::ostringstream stringToSign;
    stringToSign << kAwsAlgorithm << "\n"
                 << amzDate << "\n"
                 << credentialScope << "\n"
                 << sha256Hex(canonicalRequest.str());

    const auto kDate = hmacSha256Raw("AWS4" + secretKey, dateStamp);
    const auto kRegion = hmacSha256Raw(kDate, region);
    const auto kService = hmacSha256Raw(kRegion, kAwsService);
    const auto kSigning = hmacSha256Raw(kService, "aws4_request");
    const auto signature = hmacSha256HexFromRaw(kSigning, stringToSign.str());

    std::ostringstream authorization;
    authorization << kAwsAlgorithm << " "
                  << "Credential=" << accessKey << "/" << credentialScope << ", "
                  << "SignedHeaders=" << signedHeaders.str() << ", "
                  << "Signature=" << signature;

    return {
        .authorization = authorization.str(),
        .amzDate = amzDate,
        .payloadHash = payloadHash,
        .canonicalRequest = canonicalRequest.str(),
        .stringToSign = stringToSign.str()
    };
}

namespace {

aws::SigningCredentials sesCredentials(const config::SesEmailConfig& config, crypto::secrets::Manager& secrets) {
    if (config.auth == aws::AuthMode::RolesAnywhere) {
        if (!config.roles_anywhere) throw std::runtime_error("SES is set to IAM Roles Anywhere without its configuration");
        return aws::sessions().credentials(aws::emailRolesAnywhere(*config.roles_anywhere), aws::kEmailLabel);
    }
    const auto accessKey = secrets.getSecret(SesProvider::kAccessKeySecret);
    if (!accessKey || accessKey->empty()) throw std::runtime_error("missing SES access key secret");
    const auto secretKey = secrets.getSecret(SesProvider::kSecretKeySecret);
    if (!secretKey || secretKey->empty()) throw std::runtime_error("missing SES secret access key secret");
    return aws::SigningCredentials({.access_key = *accessKey, .secret_key = *secretKey, .session_token = {}});
}

}

SesProvider::SesProvider(
    config::SesEmailConfig config,
    std::shared_ptr<crypto::secrets::Manager> secretsManager,
    std::unique_ptr<Transport> transport
) : config_(std::move(config)),
    secretsManager_(std::move(secretsManager)),
    transport_(std::move(transport)) {}

std::string SesProvider::endpointForConfig(const config::SesEmailConfig& config) {
    if (config.endpoint && !config.endpoint->empty())
        return trimTrailingSlashes(*config.endpoint);
    return "https://email." + config.region + ".amazonaws.com";
}

SendResult SesProvider::send(const Message& message) {
    try {
        validateMessage(message);
    } catch (const std::exception& e) {
        SendResult result;
        result.errorSummary = e.what();
        return result;
    }

    if (!secretsManager_) {
        SendResult result;
        result.errorSummary = "secrets manager unavailable";
        return result;
    }
    if (!transport_) {
        SendResult result;
        result.errorSummary = "email transport unavailable";
        return result;
    }
    if (config_.region.empty()) {
        SendResult result;
        result.errorSummary = "missing SES region";
        return result;
    }

    std::optional<aws::SigningCredentials> credentials;
    try {
        credentials.emplace(sesCredentials(config_, *secretsManager_));
    } catch (const std::exception& e) {
        SendResult result;
        result.errorSummary = e.what();
        return result;
    }

    nlohmann::json body{
        {"FromEmailAddress", formatAddress(message.from)},
        {"Destination", {{"ToAddresses", nlohmann::json::array()}}},
        {"Content", {
            {"Simple", {
                {"Subject", {{"Data", message.subject}, {"Charset", "UTF-8"}}},
                {"Body", {
                    {"Html", {{"Data", message.html}, {"Charset", "UTF-8"}}},
                    {"Text", {{"Data", message.text}, {"Charset", "UTF-8"}}}
                }}
            }}
        }}
    };

    for (const auto& recipient : message.to)
        body["Destination"]["ToAddresses"].push_back(formatAddress(recipient));
    if (message.replyTo)
        body["ReplyToAddresses"] = nlohmann::json::array({formatAddress(*message.replyTo)});
    if (!message.tags.empty()) {
        body["EmailTags"] = nlohmann::json::array();
        for (const auto& [name, value] : message.tags)
            body["EmailTags"].push_back({{"Name", name}, {"Value", value}});
    }

    const auto payload = body.dump();
    const auto endpoint = splitEndpoint(endpointForConfig(config_));
    const auto& host = endpoint.host;

    // Signed with vl::sigv4::sign (vl-sigv4) as service "ses": it adds host and x-amz-date, signs the two headers
    // below, and double-encodes the path in the canonical request as SigV4 requires outside S3. The signed path is the
    // endpoint's path prefix (if any) plus kSesPath, and the URL is built from what was signed. Without a prefix the
    // request is byte for byte the one detail::signAwsV4 signed (SigV4Goldens.VlSigv4*Ses*,
    // SesProviderSendSignsLikeTheGoldens). The prefix is taken as a plain path: vl-sigv4 encodes it.
    std::string payloadHash;
    vl::sigv4::Signed signedRequest;
    try {   // throws only if OpenSSL's SHA-256/HMAC fails; send() reports failures, it doesn't throw them
        payloadHash = vl::sigv4::sha256Hex(payload);
        const vl::sigv4::Request toSign{
            .method = "POST",
            .host = host,
            .path = endpoint.prefix + kSesPath,
            .query = {},
            .headers = {{"content-type", "application/json"}, {"x-amz-content-sha256", payloadHash}},
            .payload_hash = payloadHash,
        };
        signedRequest = vl::sigv4::sign(toSign, credentials->get(), config_.region, kAwsService, vl::sigv4::Clock::now());
    } catch (const std::exception& e) {
        SendResult result;
        result.errorSummary = std::string("SES request signing failed: ") + e.what();
        return result;
    }

    HttpRequest request;
    request.method = "POST";
    request.url = endpoint.origin + signedRequest.encoded_path;
    request.headers = {
        "Content-Type: application/json",
        "Host: " + host,
        "X-Amz-Date: " + signedRequest.headers.at("x-amz-date"),
        "X-Amz-Content-Sha256: " + payloadHash,
        "Authorization: " + signedRequest.authorization
    };
    if (const auto token = signedRequest.headers.find("x-amz-security-token"); token != signedRequest.headers.end())
        request.headers.push_back("X-Amz-Security-Token: " + token->second);
    request.body = payload;

    const auto response = transport_->send(request);
    if (response.status < 200 || response.status >= 300) {
        SendResult result;
        result.errorSummary = sesResponseErrorSummary(response);
        result.httpStatus = response.status;
        return result;
    }

    SendResult result;
    result.ok = true;
    result.httpStatus = response.status;
    const auto parsed = vh::bounded_json::tryParse(response.body);
    if (!parsed.is_discarded() && parsed.contains("MessageId") && parsed["MessageId"].is_string())
        result.providerMessageId = parsed["MessageId"].get<std::string>();
    return result;
}

}
