#include "aws/Setup.hpp"

#include "storage/upstream/Names.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <regex>
#include <stdexcept>

namespace vh::aws::setup {

namespace {

std::string partitionOf(const std::string& region) {
    if (region.starts_with("cn-")) return "aws-cn";
    if (region.starts_with("us-gov-")) return "aws-us-gov";
    return "aws";
}

// 'text' as one word of a POSIX shell.
std::string shellWord(const std::string& text) {
    std::string out = "'";
    for (const char c : text) out += c == '\'' ? std::string("'\\''") : std::string(1, c);
    return out + "'";
}

std::string anchorSource(const std::string& pem) {
    return nlohmann::json{{"sourceType", "CERTIFICATE_BUNDLE"}, {"sourceData", {{"x509CertificateData", pem}}}}.dump();
}

std::string regionOfArn(const std::string& arn) {
    std::size_t at = 0;
    for (int i = 0; i < 3; ++i) {
        at = arn.find(':', at);
        if (at == std::string::npos) return {};
        ++at;
    }
    return arn.substr(at, arn.find(':', at) - at);
}

}

std::string s3Policy(const std::string& partition, const std::string& bucket) {
    using nlohmann::json;
    const auto arn = "arn:" + partition + ":s3:::" + bucket;
    const auto allow = [](json actions, const std::string& resource) {
        return json{{"Effect", "Allow"}, {"Action", std::move(actions)}, {"Resource", resource}};
    };
    return json{{"Version", "2012-10-17"},
                {"Statement",
                 json::array({allow(json::array({"s3:ListAllMyBuckets"}), "*"),
                              allow(json::array({"s3:ListBucket", "s3:ListBucketVersions",
                                                 "s3:ListBucketMultipartUploads", "s3:GetBucketLocation",
                                                 "s3:GetBucketVersioning", "s3:PutBucketVersioning",
                                                 "s3:GetLifecycleConfiguration", "s3:PutLifecycleConfiguration"}),
                                    arn),
                              allow(json::array({"s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                                                 "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:AbortMultipartUpload",
                                                 "s3:ListMultipartUploadParts", "s3:RestoreObject"}),
                                    arn + "/*")})}}
        .dump();
}

std::string sesPolicy() {
    using nlohmann::json;
    return json{{"Version", "2012-10-17"},
                {"Statement", json::array({json{{"Effect", "Allow"},
                                                {"Action", json::array({"ses:SendEmail", "ses:SendRawEmail"})},
                                                {"Resource", "*"}}})}}
        .dump();
}

std::string commands(const Input& in) {
    if (!storage::upstream::validAwsRegion(in.region))
        throw std::invalid_argument("'" + in.region + "' is not an AWS region (for example us-east-1)");
    static const std::regex bucketName(R"(^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$)");
    if (in.bucket && !std::regex_match(*in.bucket, bucketName))
        throw std::invalid_argument("'" + *in.bucket + "' is not a bucket name");

    const auto partition = partitionOf(in.region);
    // The subject's own digits: stable for this configuration, unique in the account, and safe in every AWS name.
    const auto name = in.subject.substr(0, std::string("vaulthalla-").size() + 12);
    // Built as text: the trust anchor's ARN is a shell variable until the first command has run.
    const auto trust = fmt::format(
        R"({{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"Service":"rolesanywhere.amazonaws.com"}},)"
        R"("Action":["sts:AssumeRole","sts:TagSession","sts:SetSourceIdentity"],"Condition":{{)"
        R"("StringEquals":{{"aws:PrincipalTag/x509Subject/CN":"{}"}},"ArnEquals":{{"aws:SourceArn":"$TRUST_ANCHOR_ARN"}}}}}}]}})",
        in.subject);

    std::string out = "# Run these in one shell with the AWS CLI, signed in as an administrator of the account.\n\n";
    if (in.trust_anchor_arn) {
        out += "# 1. The trust anchor: this server's certificate is registered already.\n";
        out += "TRUST_ANCHOR_ARN=" + shellWord(*in.trust_anchor_arn) + "\n\n";
    } else {
        out += "# 1. The trust anchor: register this server's certificate. Every key of this server can use it.\n";
        out += "cat > vaulthalla-trust-anchor.json <<'EOF'\n" + anchorSource(in.certificate_pem) + "\nEOF\n";
        out += fmt::format("TRUST_ANCHOR_ARN=$(aws rolesanywhere create-trust-anchor --region {} --name vaulthalla "
                           "--enabled \\\n  --source file://vaulthalla-trust-anchor.json "
                           "--query trustAnchor.trustAnchorArn --output text)\n\n",
                           in.region);
    }
    out += "# 2. A role that only this configuration's certificates can assume, and what it may do.\n";
    out += "cat > vaulthalla-role-trust.json <<EOF\n" + trust + "\nEOF\n";
    out += fmt::format("ROLE_ARN=$(aws iam create-role --role-name {} \\\n  --assume-role-policy-document "
                       "file://vaulthalla-role-trust.json --query Role.Arn --output text)\n",
                       name);
    const auto policy = in.key_name ? s3Policy(partition, in.bucket.value_or(kBucketPlaceholder)) : sesPolicy();
    if (in.key_name && !in.bucket) out += fmt::format("# Replace {} with the bucket's name.\n", kBucketPlaceholder);
    out += "cat > vaulthalla-role-policy.json <<'EOF'\n" + policy + "\nEOF\n";
    out += fmt::format("aws iam put-role-policy --role-name {} --policy-name vaulthalla \\\n"
                       "  --policy-document file://vaulthalla-role-policy.json\n\n",
                       name);
    out += "# 3. The profile that offers the role to Roles Anywhere.\n";
    out += fmt::format("PROFILE_ARN=$(aws rolesanywhere create-profile --region {} --name {} --enabled \\\n"
                       "  --role-arns \"$ROLE_ARN\" --query profile.profileArn --output text)\n\n",
                       in.region, name);
    out += "# 4. The command to run on the Vaulthalla server.\n";
    const std::string arns = " --trust-anchor $TRUST_ANCHOR_ARN --profile $PROFILE_ARN --role $ROLE_ARN\"\n";
    if (!in.key_name) out += "echo \"vh email provider ses set --region " + in.region + arns;
    else if (in.key_id) out += fmt::format("echo \"vh api-key update {}", *in.key_id) + arns;
    else out += "echo " + shellWord("vh api-key create " + shellWord(*in.key_name) + " --provider aws") + "\"" + arns;
    return out;
}

std::string updateTrustAnchorCommands(const std::string& trustAnchorArn, const std::string& bundle) {
    return "cat > vaulthalla-trust-anchor.json <<'EOF'\n" + anchorSource(bundle) + "\nEOF\n" +
           fmt::format("aws rolesanywhere update-trust-anchor --region {} --trust-anchor-id {} \\\n"
                       "  --source file://vaulthalla-trust-anchor.json\n",
                       regionOfArn(trustAnchorArn), shellWord(trustAnchorArn.substr(trustAnchorArn.find('/') + 1)));
}

}
