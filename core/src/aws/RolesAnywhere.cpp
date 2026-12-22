#include "aws/RolesAnywhere.hpp"

#include <nlohmann/json.hpp>
#include <vl/sigv4/crypto.hpp>

#include <array>
#include <regex>
#include <stdexcept>
#include <vector>

namespace vh::aws {

namespace {

// arn:partition:service:region:account:resource
struct ArnParts {
    std::string partition, service, region, account, resource;
};

std::optional<ArnParts> splitArn(const std::string& arn) {
    std::array<std::string, 5> head;
    std::size_t at = 0;
    for (auto& field : head) {
        const auto colon = arn.find(':', at);
        if (colon == std::string::npos) return std::nullopt;
        field = arn.substr(at, colon - at);
        at = colon + 1;
    }
    if (head[0] != "arn") return std::nullopt;
    return ArnParts{.partition = head[1], .service = head[2], .region = head[3], .account = head[4],
                    .resource = arn.substr(at)};
}

// A Roles Anywhere resource: the region becomes part of a host name, so only a real region code passes.
std::optional<ArnParts> rolesAnywhereArn(const std::string& arn, const std::string_view resource) {
    static const std::regex re(R"(^arn:aws(-[a-z]+)*:rolesanywhere:[a-z]{2,4}(-[a-z]+){1,2}-[0-9]{1,2}:[0-9]{12}:)"
                               R"([a-z-]+/[A-Za-z0-9-]{1,64}$)");
    if (arn.size() > 256 || !std::regex_match(arn, re)) return std::nullopt;
    auto parts = splitArn(arn);
    if (!parts || !parts->resource.starts_with(std::string(resource) + "/")) return std::nullopt;
    return parts;
}

std::optional<ArnParts> roleArn(const std::string& arn) {
    static const std::regex re(R"(^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/[\x21-\x7e]{1,576}$)");
    if (arn.size() > 1024 || !std::regex_match(arn, re)) return std::nullopt;
    return splitArn(arn);
}

std::string subjectOf(const std::string& what) {
    return "vaulthalla-" + vl::sigv4::sha256Hex("vaulthalla/aws-roles-anywhere/subject/v1\n" + what).substr(0, 32);
}

nlohmann::json textOrNull(const std::string& value) {
    return value.empty() ? nlohmann::json(nullptr) : nlohmann::json(value);
}

std::string textAt(const nlohmann::json& j, const char* name) {
    return j.contains(name) && !j.at(name).is_null() ? j.at(name).get<std::string>() : std::string{};
}

// Empties every <name>...</name> element.
void emptyElement(std::string& text, const std::string& name) {
    const auto open = "<" + name + ">", close = "</" + name + ">";
    for (std::size_t at = 0; (at = text.find(open, at)) != std::string::npos; at += open.size() + close.size()) {
        const auto start = at + open.size();
        const auto end = text.find(close, start);
        text.erase(start, end == std::string::npos ? std::string::npos : end - start);
    }
}

}

std::string_view to_string(const AuthMode mode) noexcept {
    return mode == AuthMode::RolesAnywhere ? "roles_anywhere" : "access_key";
}

AuthMode authModeFromString(const std::string_view text) {
    if (text == "access_key") return AuthMode::AccessKey;
    if (text == "roles_anywhere") return AuthMode::RolesAnywhere;
    throw std::invalid_argument("unknown AWS authentication '" + std::string(text) + "' (roles_anywhere, access_key)");
}

std::string_view to_string(const CertificateSource source) noexcept {
    return source == CertificateSource::Files ? "files" : "managed";
}

CertificateSource certificateSourceFromString(const std::string_view text) {
    if (text == "managed") return CertificateSource::Managed;
    if (text == "files") return CertificateSource::Files;
    throw std::invalid_argument("unknown certificate source '" + std::string(text) + "' (managed, files)");
}

std::string RolesAnywhere::sessionRegion() const {
    const auto parts = splitArn(trust_anchor_arn);
    return parts ? parts->region : std::string{};
}

std::string RolesAnywhere::accountId() const {
    const auto parts = splitArn(role_arn);
    return parts ? parts->account : std::string{};
}

std::string RolesAnywhere::cacheKey() const { return nlohmann::json(*this).dump(); }

std::optional<std::string> problemWith(const RolesAnywhere& c) {
    const auto anchor = rolesAnywhereArn(c.trust_anchor_arn, "trust-anchor");
    if (!anchor)
        return "the trust anchor ARN must look like arn:aws:rolesanywhere:<region>:<account>:trust-anchor/<id>";
    const auto profile = rolesAnywhereArn(c.profile_arn, "profile");
    if (!profile) return "the profile ARN must look like arn:aws:rolesanywhere:<region>:<account>:profile/<id>";
    const auto role = roleArn(c.role_arn);
    if (!role) return "the role ARN must look like arn:aws:iam::<account>:role/<name>";
    if (anchor->region != profile->region)
        return "the trust anchor is in " + anchor->region + " but the profile is in " + profile->region +
               "; Roles Anywhere needs both in one region";
    if (anchor->account != profile->account || anchor->account != role->account ||
        anchor->partition != profile->partition || anchor->partition != role->partition)
        return "the trust anchor, the profile and the role must belong to one AWS account";
    if (c.duration_seconds && (*c.duration_seconds < kMinSessionSeconds || *c.duration_seconds > kMaxSessionSeconds))
        return "the session duration must be 900 to 43200 seconds (15 minutes to 12 hours)";
    if (c.source == CertificateSource::Managed) {
        if (!c.certificate_path.empty() || !c.private_key_path.empty() || !c.chain_path.empty())
            return "certificate file paths need the certificate source 'files'";
        return std::nullopt;
    }
    if (c.certificate_path.empty() || c.private_key_path.empty())
        return "the certificate source 'files' needs a certificate path and a private key path";
    for (const auto* path : {&c.certificate_path, &c.private_key_path, &c.chain_path})
        if (!path->empty() && !path->starts_with('/')) return "certificate file paths must be absolute: " + *path;
    return std::nullopt;
}

RolesAnywhere withSetupCode(RolesAnywhere config, const std::string& text) {
    // A role's name may hold a comma, which also separates the ARNs: it ends where the next ARN starts.
    static const std::regex arn(R"(arn:aws[a-z-]*:(?:rolesanywhere:[a-z0-9-]+:[0-9]{12}:(trust-anchor|profile)/[A-Za-z0-9-]+)"
                                R"(|iam::[0-9]{12}:(role)/(?:(?!,arn:)[A-Za-z0-9_+=,.@/-])+))");
    if (text.size() > 8192) throw std::invalid_argument("that is too long to be a setup code");
    std::array<std::string*, 3> fields{&config.trust_anchor_arn, &config.profile_arn, &config.role_arn};
    std::array<bool, 3> seen{};
    for (std::sregex_iterator it(text.begin(), text.end(), arn), end; it != end; ++it) {
        const auto kind = (*it)[1].matched ? (*it)[1].str() : (*it)[2].str();
        const std::size_t at = kind == "trust-anchor" ? 0 : kind == "profile" ? 1 : 2;
        if (seen[at] && *fields[at] != it->str())
            throw std::invalid_argument("the setup code names more than one " + kind + "; paste the code of one setup");
        *fields[at] = it->str();
        seen[at] = true;
    }
    if (!seen[0] || !seen[1] || !seen[2])
        throw std::invalid_argument("that is not a setup code: it holds the ARNs of a trust anchor, a profile and a role "
                                    "(copy SetupCode from the Outputs tab of the stack in AWS)");
    return config;
}

std::string subjectForKey(const std::string_view nodeId, const unsigned int ownerId, const std::string_view keyName) {
    return subjectOf("key\n" + std::string(nodeId) + "\n" + std::to_string(ownerId) + "\n" + std::string(keyName));
}

std::string subjectForEmail(const std::string_view nodeId) { return subjectOf("email\n" + std::string(nodeId)); }

void to_json(nlohmann::json& j, const RolesAnywhere& c) {
    j = {{"trust_anchor_arn", c.trust_anchor_arn},
         {"profile_arn", c.profile_arn},
         {"role_arn", c.role_arn},
         {"duration_seconds", c.duration_seconds ? nlohmann::json(*c.duration_seconds) : nlohmann::json(nullptr)},
         {"certificate_source", std::string(to_string(c.source))},
         {"certificate_path", textOrNull(c.certificate_path)},
         {"private_key_path", textOrNull(c.private_key_path)},
         {"chain_path", textOrNull(c.chain_path)},
         {"subject", textOrNull(c.subject)}};
}

void from_json(const nlohmann::json& j, RolesAnywhere& c) {
    if (!j.is_object()) throw std::invalid_argument("roles_anywhere must be an object");
    c.trust_anchor_arn = textAt(j, "trust_anchor_arn");
    c.profile_arn = textAt(j, "profile_arn");
    c.role_arn = textAt(j, "role_arn");
    c.duration_seconds.reset();
    if (j.contains("duration_seconds") && !j.at("duration_seconds").is_null()) {
        const auto& d = j.at("duration_seconds");
        if (!d.is_number_integer() || d.get<std::int64_t>() < 0 || d.get<std::int64_t>() > kMaxSessionSeconds)
            throw std::invalid_argument("the session duration must be 900 to 43200 seconds (15 minutes to 12 hours)");
        c.duration_seconds = d.get<std::uint32_t>();
    }
    const auto source = textAt(j, "certificate_source");
    c.source = source.empty() ? CertificateSource::Managed : certificateSourceFromString(source);
    c.certificate_path = textAt(j, "certificate_path");
    c.private_key_path = textAt(j, "private_key_path");
    c.chain_path = textAt(j, "chain_path");
}

bool isS3Endpoint(const std::string& endpoint) {
    static const std::regex re(R"(^https://(s3|(bucket\.vpce-[a-z0-9-]+\.s3|s3(-fips)?(\.dualstack)?))"
                               R"(\.[a-z]{2,4}(-[a-z]+){1,2}-[0-9]{1,2}(\.vpce)?)\.amazonaws\.com(\.cn)?/?$)");
    return endpoint.size() <= 256 && std::regex_match(endpoint, re);
}

std::string redactSignedEcho(std::string text) {
    for (const auto* element : {"CanonicalRequest", "CanonicalRequestBytes", "Token-0"}) emptyElement(text, element);
    static constexpr std::string_view kHeader = "x-amz-security-token:";
    for (std::size_t at = 0; (at = text.find(kHeader, at)) != std::string::npos; at += kHeader.size()) {
        const auto start = at + kHeader.size();
        // The value is base64: it ends at the line's end, real or escaped in JSON.
        const auto end = text.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_- ",
                                                start);
        text.replace(start, end == std::string::npos ? std::string::npos : end - start, "[redacted]");
    }
    return text;
}

}
