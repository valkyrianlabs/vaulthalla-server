#include "protocols/shell/util/rolesAnywhere.hpp"

#include "ops/Error.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/util/argsHelpers.hpp"

#include <stdexcept>
#include <string>
#include <utility>

namespace vh::protocols::shell {

std::optional<aws::RolesAnywhere> rolesAnywhereFromOptions(const CommandCall& call,
                                                           const std::optional<aws::RolesAnywhere>& current) {
    auto config = current.value_or(aws::RolesAnywhere{});
    bool given = false;
    const auto take = [&](const char* option, std::string& into) {
        const auto value = optVal(call, std::string(option));
        if (!value) return false;
        into = *value;
        given = true;
        return true;
    };
    const bool anchor = take("trust-anchor", config.trust_anchor_arn);
    const bool profile = take("profile", config.profile_arn);
    const bool role = take("role", config.role_arn);
    if (const auto code = optVal(call, std::string("setup-code"))) {
        if (anchor || profile || role) throw ops::Invalid("--setup-code holds the three ARNs; leave out the others");
        try {
            config = aws::withSetupCode(std::move(config), *code);
        } catch (const std::invalid_argument& e) {
            throw ops::Invalid(e.what());
        }
        given = true;
    }
    if (const auto duration = optVal(call, std::string("duration"))) {
        const auto seconds = parseUInt(*duration);
        if (!seconds) throw ops::Invalid("--duration is a number of seconds, 900 to 43200");
        config.duration_seconds = *seconds;
        given = true;
    }
    const bool certificate = take("certificate", config.certificate_path);
    const bool key = take("private-key", config.private_key_path);
    const bool chain = take("chain", config.chain_path);
    if (hasFlag(call, "managed")) {
        if (certificate || key || chain) throw ops::Invalid("--managed and certificate files exclude each other");
        config.source = aws::CertificateSource::Managed;
        config.certificate_path.clear();
        config.private_key_path.clear();
        config.chain_path.clear();
        given = true;
    } else if (certificate || key || chain) {
        config.source = aws::CertificateSource::Files;
    }
    if (!given) return std::nullopt;
    return config;
}

std::string setupSteps(const ops::aws_authority::Setup& setup, const bool bucketNamed) {
    return "1. Open this link in a browser that is signed in to AWS as an administrator:\n\n" + setup.console_url +
           "\n\n2. " + (bucketNamed ? "" : "Enter the bucket's name. ") +
           "Tick the box about IAM resources, choose Create stack, and wait until it is complete (under a minute).\n"
           "3. Copy SetupCode from the stack's Outputs tab.\n";
}

aws::RolesAnywhere setUpRolesAnywhere(const CommandCall& call, ops::aws_authority::SetupRequest request) {
    auto& io = *call.io;
    if (!request.region) request.region = io.prompt("AWS region: [us-east-1]", "us-east-1");
    if (!request.email && !request.bucket) {
        request.bucket = io.prompt("S3 bucket this key may use:", "");
        request.create_bucket = io.confirm("Should AWS create this bucket now? [no]", true);
    }
    const auto setup = ops::aws_authority::setup(call.user, request);
    io.print(setup.console_url.empty() ? setup.commands + "\n" : setupSteps(setup, true) + "\n");
    try {
        return aws::withSetupCode({}, io.prompt(setup.console_url.empty() ? "The three ARNs, or the vh command it printed:"
                                                                          : "SetupCode:", ""));
    } catch (const std::invalid_argument& e) {
        throw ops::Invalid(e.what());
    }
}

}
