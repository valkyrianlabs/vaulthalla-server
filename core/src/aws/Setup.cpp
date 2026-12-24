#include "aws/Setup.hpp"

#include "json/Bounded.hpp"
#include "storage/s3/sigv4/Signer.hpp"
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

void check(const Input& in) {
    if (!storage::upstream::validAwsRegion(in.region))
        throw std::invalid_argument("'" + in.region + "' is not an AWS region (for example us-east-1)");
    static const std::regex bucketName(R"(^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$)");
    if (in.bucket && !std::regex_match(*in.bucket, bucketName))
        throw std::invalid_argument("'" + *in.bucket + "' is not a bucket name");
    if (in.create_bucket && !(in.key_name && in.bucket)) throw std::invalid_argument("name the bucket to create");
}

// The subject's own digits: stable for this configuration, unique in the account, and safe in every AWS name.
std::string resourceName(const std::string& subject) {
    return subject.substr(0, std::string("vaulthalla-").size() + 12);
}

// The vh command that uses a setup; its Roles Anywhere options follow.
std::string useCommand(const Input& in) {
    if (!in.key_name) return "vh email provider ses set --region " + in.region;
    if (in.key_id) return fmt::format("vh api-key update {}", *in.key_id);
    return "vh api-key create " + shellWord(*in.key_name) + " --provider aws";
}

// A failed stack keeps its name in AWS, so a corrected setup gets another; the same setup again finds the stack it made.
std::string stackName(const Input& in) {
    const auto setup = in.bucket.value_or("") + (in.create_bucket ? "\nnew" : "");
    return resourceName(in.subject) + "-" + storage::s3::sigv4::sha256Hex(setup).substr(0, 6);
}

// The certificate without its PEM markers and line breaks, which a console link can't carry.
std::string certificateBody(const std::string& pem) {
    static const std::regex markers("-----(BEGIN|END) CERTIFICATE-----|\\s");
    return std::regex_replace(pem, markers, "");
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
    check(in);
    const auto partition = partitionOf(in.region);
    const auto name = resourceName(in.subject);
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
    if (in.create_bucket) {
        // us-east-1 is the one region S3 refuses as a location.
        const auto location = in.region == "us-east-1"
                                  ? std::string{}
                                  : " \\\n  --create-bucket-configuration LocationConstraint=" + in.region;
        out += fmt::format("aws s3api create-bucket --region {} --bucket {}{}\n", in.region, *in.bucket, location);
    }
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
    return out + "echo " + shellWord(useCommand(in)) +
           "\" --trust-anchor $TRUST_ANCHOR_ARN --profile $PROFILE_ARN --role $ROLE_ARN\"\n";
}

std::string stackTemplate() {
    using nlohmann::json;
    const auto ref = [](const char* name) { return json{{"Ref", name}}; };
    const auto sub = [](const std::string& text) { return json{{"Fn::Sub", text}}; };
    const auto att = [](const char* resource, const char* attribute) {
        return json{{"Fn::GetAtt", json::array({resource, attribute})}};
    };
    const auto equals = [&](const char* parameter, const char* value) {
        return json{{"Fn::Equals", json::array({ref(parameter), value})}};
    };
    // The policies `commands` prints, with the template's own names in place of the partition and the bucket.
    const auto policy = [&](const std::string& text) {
        auto document = vh::bounded_json::parse(text);
        for (auto& statement : document.at("Statement"))
            if (const auto resource = statement.at("Resource").get<std::string>(); resource != "*")
                statement["Resource"] = sub(resource);
        return json::array({json{{"PolicyName", "vaulthalla"}, {"PolicyDocument", std::move(document)}}});
    };

    json out;
    out["AWSTemplateFormatVersion"] = "2010-09-09";
    out["Description"] =
        "Lets one Vaulthalla server sign in to AWS with its own certificate (IAM Roles Anywhere). Creates no access key. "
        "When the stack is complete, copy SetupCode from the Outputs tab into Vaulthalla.";
    out["Metadata"]["AWS::CloudFormation::Interface"] = {
        {"ParameterGroups",
         json::array({json{{"Label", {{"default", "What Vaulthalla may use"}}},
                           {"Parameters", json::array({"Purpose", "Bucket", "CreateBucket"})}},
                      json{{"Label", {{"default", "Your Vaulthalla server (filled in by Vaulthalla; leave as is)"}}},
                           {"Parameters", json::array({"Subject", "Certificate"})}}})},
        {"ParameterLabels",
         {{"Purpose", {{"default", "Service"}}},
          {"Bucket", {{"default", "S3 bucket"}}},
          {"CreateBucket", {{"default", "Create the bucket"}}},
          {"Subject", {{"default", "Certificate name"}}},
          {"Certificate", {{"default", "Certificate"}}}}}};
    out["Parameters"] = {
        {"Purpose",
         {{"Type", "String"},
          {"Default", "S3"},
          {"AllowedValues", json::array({"S3", "SES"})},
          {"Description", "S3 for a vault, SES for sending email."}}},
        {"Bucket",
         {{"Type", "String"},
          {"Default", ""},
          {"AllowedPattern", "^$|^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"},
          {"ConstraintDescription", "a bucket name: lowercase letters, digits, dots and hyphens"},
          {"Description", "The only bucket Vaulthalla may use. Leave it empty for SES."}}},
        {"CreateBucket",
         {{"Type", "String"},
          {"Default", "no"},
          {"AllowedValues", json::array({"no", "yes"})},
          {"Description", "yes creates the bucket, private. Deleting the stack never deletes it."}}},
        {"Subject",
         {{"Type", "String"},
          {"AllowedPattern", "^vaulthalla-[0-9a-f]{32}$"},
          {"Description", "The role trusts only certificates with this name."}}},
        {"Certificate",
         {{"Type", "String"},
          {"AllowedPattern", "^[A-Za-z0-9+/]+={0,2}$"},
          {"Description", "The server's public certificate. It holds no secret."}}}};
    out["Rules"]["BucketIsNamed"] = {
        {"RuleCondition", equals("Purpose", "S3")},
        {"Assertions", json::array({json{{"Assert", {{"Fn::Not", json::array({equals("Bucket", "")})}}},
                                         {"AssertDescription", "Name the S3 bucket Vaulthalla may use"}}})}};
    out["Conditions"] = {
        {"Email", equals("Purpose", "SES")},
        {"NewBucket", {{"Fn::And", json::array({equals("Purpose", "S3"), equals("CreateBucket", "yes")})}}}};

    auto& resources = out["Resources"];
    resources["VaultBucket"] = {
        {"Type", "AWS::S3::Bucket"},
        {"Condition", "NewBucket"},
        {"DeletionPolicy", "RetainExceptOnCreate"},   // kept, unless the stack that made it failed: a retry needs the name
        {"UpdateReplacePolicy", "Retain"},
        {"Properties",
         {{"BucketName", ref("Bucket")},
          {"PublicAccessBlockConfiguration",
           {{"BlockPublicAcls", true},
            {"BlockPublicPolicy", true},
            {"IgnorePublicAcls", true},
            {"RestrictPublicBuckets", true}}}}}};
    resources["TrustAnchor"] = {
        {"Type", "AWS::RolesAnywhere::TrustAnchor"},
        {"Properties",
         {{"Name", ref("AWS::StackName")},
          {"Enabled", true},
          {"Source",
           {{"SourceType", "CERTIFICATE_BUNDLE"},
            {"SourceData",
             {{"X509CertificateData",
               sub("-----BEGIN CERTIFICATE-----\n${Certificate}\n-----END CERTIFICATE-----\n")}}}}}}}};
    resources["Role"] = {
        {"Type", "AWS::IAM::Role"},
        {"Properties",
         {{"Description", sub("Vaulthalla (${AWS::StackName})")},
          {"AssumeRolePolicyDocument",
           {{"Version", "2012-10-17"},
            {"Statement",
             json::array({json{
                 {"Effect", "Allow"},
                 {"Principal", {{"Service", "rolesanywhere.amazonaws.com"}}},
                 {"Action", json::array({"sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"})},
                 {"Condition",
                  {{"StringEquals", {{"aws:PrincipalTag/x509Subject/CN", ref("Subject")}}},
                   {"ArnEquals", {{"aws:SourceArn", att("TrustAnchor", "TrustAnchorArn")}}}}}}})}}},
          {"Policies", {{"Fn::If", json::array({"Email", policy(sesPolicy()),
                                                policy(s3Policy("${AWS::Partition}", "${Bucket}"))})}}}}}};
    resources["Profile"] = {{"Type", "AWS::RolesAnywhere::Profile"},
                            {"Properties",
                             {{"Name", ref("AWS::StackName")},
                              {"Enabled", true},
                              {"RoleArns", json::array({att("Role", "Arn")})}}}};
    out["Outputs"]["SetupCode"] = {
        {"Description", "Copy this into Vaulthalla."},
        {"Value", sub("${TrustAnchor.TrustAnchorArn},${Profile.ProfileArn},${Role.Arn}")}};
    return out.dump(2) + "\n";
}

std::string consoleUrl(const Input& in) {
    check(in);
    if (partitionOf(in.region) != "aws") return {};
    const auto encoded = [](const std::string& value) { return storage::s3::sigv4::uriEncode(value, true); };
    std::string out = fmt::format("https://{0}.console.aws.amazon.com/cloudformation/home?region={0}#/stacks/create/review"
                                  "?templateURL={1}&stackName={2}",
                                  in.region, encoded(kTemplateUrl), stackName(in));
    const auto parameter = [&](const char* name, const std::string& value) {
        out += fmt::format("&param_{}={}", name, encoded(value));
    };
    parameter("Purpose", in.key_name ? "S3" : "SES");
    if (in.key_name && in.bucket) parameter("Bucket", *in.bucket);
    if (in.create_bucket) parameter("CreateBucket", "yes");
    parameter("Subject", in.subject);
    parameter("Certificate", certificateBody(in.certificate_pem));
    return out;
}

std::string finishCommand(const Input& in) { return useCommand(in) + " --setup-code " + shellWord(kCodePlaceholder); }

std::string updateTrustAnchorCommands(const std::string& trustAnchorArn, const std::string& bundle) {
    return "cat > vaulthalla-trust-anchor.json <<'EOF'\n" + anchorSource(bundle) + "\nEOF\n" +
           fmt::format("aws rolesanywhere update-trust-anchor --region {} --trust-anchor-id {} \\\n"
                       "  --source file://vaulthalla-trust-anchor.json\n",
                       regionOfArn(trustAnchorArn), shellWord(trustAnchorArn.substr(trustAnchorArn.find('/') + 1)));
}

}
