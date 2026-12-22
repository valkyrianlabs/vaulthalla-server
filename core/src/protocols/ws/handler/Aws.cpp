#include "protocols/ws/handler/Aws.hpp"

#include "ops/AwsAuthority.hpp"
#include "ops/Error.hpp"
#include "protocols/ws/Session.hpp"
#include "rbac/identities/User.hpp"

#include <nlohmann/json.hpp>

#include <optional>
#include <string>

namespace vh::protocols::ws::handler {

namespace {

std::optional<std::string> awsText(const nlohmann::json& payload, const char* field) {
    if (!payload.contains(field) || payload.at(field).is_null()) return std::nullopt;
    if (!payload.at(field).is_string()) throw vh::ops::Invalid(std::string(field) + " must be a string");
    return payload.at(field).get<std::string>();
}

}

nlohmann::json Aws::setup(const nlohmann::json& payload, const std::shared_ptr<Session>& session) {
    vh::ops::aws_authority::SetupRequest req{.email = payload.value("email", false),
                                             .region = awsText(payload, "region"),
                                             .bucket = awsText(payload, "bucket")};
    const auto name = awsText(payload, "name");
    const bool id = payload.contains("id") && !payload.at("id").is_null();
    if (id && name) throw vh::ops::Invalid("name an API key by id or by name, not both");
    if (id) req.key = payload.at("id").get<unsigned int>();
    else if (name) req.key = *name;
    const auto out = vh::ops::aws_authority::setup(session->user, req);
    return {{"subject", out.subject}, {"region", out.region}, {"commands", out.commands}, {"existing", out.existing}};
}

}
