#include "protocols/shell/util/rolesAnywhere.hpp"

#include "ops/Error.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/util/argsHelpers.hpp"

#include <string>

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
    take("trust-anchor", config.trust_anchor_arn);
    take("profile", config.profile_arn);
    take("role", config.role_arn);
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

aws::RolesAnywhere promptRolesAnywhere(IO& io, const std::string& setupCommand) {
    io.print("IAM Roles Anywhere needs three ARNs from AWS. Run `" + setupCommand +
             "` first: it prints the AWS commands that create them.\n");
    aws::RolesAnywhere config;
    config.trust_anchor_arn = io.prompt("Trust anchor ARN:", "");
    config.profile_arn = io.prompt("Profile ARN:", "");
    config.role_arn = io.prompt("Role ARN:", "");
    return config;
}

}
