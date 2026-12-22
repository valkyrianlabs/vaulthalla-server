#pragma once

#include "aws/Authority.hpp"
#include "ops/APIKeys.hpp"
#include "ops/Actor.hpp"

#include <nlohmann/json_fwd.hpp>

#include <optional>
#include <string>
#include <vector>

// This node's AWS certificate authority (aws/Authority.hpp) and the setup of IAM Roles Anywhere, shared by `vh aws ...`
// and the ws aws.* commands. Reading and setting up needs what creating an API key needs; rotating, confirming,
// cancelling and removing the authority is for super admins, needs a verified session and is audited.
namespace vh::ops::aws_authority {

struct Status {
    std::optional<aws::authority::Info> active{}, next{};
    std::vector<std::string> used_by{};   // "API key 'archive'", "SES email": what signs in with managed certificates
    std::vector<std::string> trust_anchors{};   // the distinct trust anchors of those
};
// {"active": {...}|null, "next": {...}|null, "used_by": [...], "trust_anchors": [...]}, times in ISO 8601.
void to_json(nlohmann::json& j, const Status& s);

// Changes nothing: the authority is created by the first setup or the first session that needs it.
[[nodiscard]] Status get(const Actor& actor);

// Stages the next authority (or returns the one already staged): the trust anchor needs both certificates now.
[[nodiscard]] Status rotate(const Actor& actor);
// Makes the staged authority the active one after AWS accepted a session with it for everything that uses managed
// certificates. Conflict, naming them and why, when one got no session: only one that AWS definitively refuses with the
// certificate in use as well is passed over (never one that failed for want of an answer).
[[nodiscard]] Status confirm(const Actor& actor);
// Drops the staged authority.
[[nodiscard]] Status cancel(const Actor& actor);
// Deletes the authority (NeedsConfirmation first). Conflict while something signs in with it, unless its private key can
// no longer be opened.
void remove(const Actor& actor, bool confirmed);

// The aws rolesanywhere update-trust-anchor commands that put the active and, when staged, the next certificate in every
// trust anchor of `status`.
[[nodiscard]] std::string trustAnchorCommands(const Status& status);

struct SetupRequest {
    std::optional<api_keys::Ref> key{};   // an existing key, or the name of one to create
    bool email{false};                    // SES email instead of a key
    std::optional<std::string> region{};  // defaults to the key's, or SES email's
    std::optional<std::string> bucket{};
    bool create_bucket{false};            // the setup in AWS creates the bucket too
};
struct Setup {
    std::string subject, region, commands;
    std::string console_url;   // opens the AWS console on the filled-in setup; empty where AWS can't (aws/Setup.hpp)
    std::string finish;        // the vh command to run with the SetupCode that shows
    bool existing{false};   // the key exists: the last command converts or changes it
};
// {"subject", "region", "console_url"|null, "commands", "existing"}.
void to_json(nlohmann::json& j, const Setup& s);
[[nodiscard]] Setup setup(const Actor& actor, const SetupRequest& req);

}
