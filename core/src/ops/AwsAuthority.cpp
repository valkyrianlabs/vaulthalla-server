#include "ops/AwsAuthority.hpp"

#include "audit/Trail.hpp"
#include "auth/stepup/StepUp.hpp"
#include "aws/Overview.hpp"
#include "aws/Sessions.hpp"
#include "aws/Setup.hpp"
#include "config/Registry.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/vault/APIKey.hpp"
#include "ops/Error.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/resolver/admin/all.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <ctime>
#include <utility>

namespace vh::ops::aws_authority {

namespace {

// AWS's own answer that the certificate, role or profile is not acceptable, as opposed to no answer or a busy one.
bool definitelyRefused(const aws::SessionError& e) {
    return e.kind() == aws::SessionError::Kind::Refused &&
           (e.code() == "AccessDeniedException" || e.code() == "ResourceNotFoundException" ||
            e.code() == "ValidationException");
}

namespace authority = aws::authority;
using KeyPerm = rbac::permission::admin::keys::APIPermissions;

std::vector<aws::Configured> managedUses() {
    auto out = aws::configured();
    std::erase_if(out, [](const auto& use) { return use.config.source != aws::CertificateSource::Managed; });
    return out;
}

bool mayCreateKeys(const Actor& actor) {
    return rbac::resolver::Admin::has<KeyPerm>({.user = actor, .permission = KeyPerm::Create, .target_user_id = actor->id});
}

void requireSetup(const Actor& actor) {
    requireActor(actor);
    if (!mayCreateKeys(actor)) throw Denied("setting up AWS access needs the permission to create API keys");
}

void requireAuthorityAdmin(const Actor& actor) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins can change this server's AWS certificate authority");
    auth::stepup::require(auth::stepup::Family::Secrets);
}

void auditAuthority(const Actor& actor, const std::string& action, const std::string& message, nlohmann::json details) {
    vh::audit::record({.action = "aws.authority." + action, .actor_id = actor->id, .actor = actor->name(),
                       .details = std::move(details)},
                      "[ops::aws_authority] " + actor->name() + " " + message);
}

std::string authorityIso(const vl::sigv4::TimePoint t) {
    const auto seconds = std::chrono::system_clock::to_time_t(t);
    std::tm tm{};
    gmtime_r(&seconds, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

nlohmann::json infoJson(const std::optional<authority::Info>& info) {
    if (!info) return nullptr;
    return {{"certificate_pem", info->certificate_pem},
            {"fingerprint", info->fingerprint},
            {"common_name", info->common_name},
            {"not_before", authorityIso(info->not_before)},
            {"not_after", authorityIso(info->not_after)}};
}

Status currentStatus() {
    Status out{.active = authority::find(authority::State::Active), .next = authority::find(authority::State::Next)};
    for (const auto& use : managedUses()) {
        out.used_by.push_back(use.label);
        if (std::ranges::find(out.trust_anchors, use.config.trust_anchor_arn) == out.trust_anchors.end())
            out.trust_anchors.push_back(use.config.trust_anchor_arn);
    }
    return out;
}

vl::sigv4::TimePoint clockNow() { return vl::sigv4::Clock::now(); }

bool authorityOpens() {
    try {
        (void)authority::issue(authority::State::Active, "vaulthalla-check", clockNow());
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

}

void to_json(nlohmann::json& j, const Status& s) {
    j = {{"active", infoJson(s.active)},
         {"next", infoJson(s.next)},
         {"used_by", s.used_by},
         {"trust_anchors", s.trust_anchors}};
}

Status get(const Actor& actor) {
    requireSetup(actor);
    return currentStatus();
}

Status rotate(const Actor& actor) {
    requireAuthorityAdmin(actor);
    (void)authority::ensure(clockNow());
    const auto next = authority::stage(clockNow());
    auditAuthority(actor, "rotate", "staged a new AWS certificate authority", {{"fingerprint", next.fingerprint}});
    return currentStatus();
}

Status confirm(const Actor& actor) {
    requireAuthorityAdmin(actor);
    const auto next = authority::find(authority::State::Next);
    if (!next) throw Conflict("no new AWS certificate authority is waiting; start with vh aws authority rotate");
    const auto from = [](const authority::State state) {
        return [state](const aws::RolesAnywhere& config, const vl::sigv4::TimePoint now) {
            return authority::issue(state, config.subject, now);
        };
    };
    std::string refused;
    for (const auto& use : managedUses()) {
        try {
            (void)aws::sessions().create(use.config, use.label, from(authority::State::Next));
        } catch (const aws::SessionError& e) {
            // One that AWS refuses with the certificate in use too is broken for another reason: it holds nothing up.
            // No answer, a busy AWS or anything unclear is not that: the working authority must not be dropped for it.
            std::string why = e.what();
            try {
                (void)aws::sessions().create(use.config, use.label, from(authority::State::Active));
            } catch (const aws::SessionError& active) {
                if (definitelyRefused(active)) continue;
                why += std::string("\n    and with the certificate in use: ") + active.what();
            }
            refused += "\n  " + why;
        }
    }
    if (!refused.empty())
        throw Conflict("AWS has not accepted the new certificate for everything that uses it, so the old one stays "
                       "in use. Update the trust anchor (vh aws authority show prints the command) and confirm again:" + refused);
    if (!authority::promote()) throw Conflict("no new AWS certificate authority is waiting");
    aws::sessions().forgetAll();
    auditAuthority(actor, "confirm", "switched to the new AWS certificate authority", {{"fingerprint", next->fingerprint}});
    return currentStatus();
}

Status cancel(const Actor& actor) {
    requireAuthorityAdmin(actor);
    if (!authority::discard()) throw Conflict("no new AWS certificate authority is waiting");
    auditAuthority(actor, "cancel", "dropped the staged AWS certificate authority", nlohmann::json::object());
    return currentStatus();
}

void remove(const Actor& actor, const bool confirmed) {
    requireAuthorityAdmin(actor);
    const auto active = authority::find(authority::State::Active);
    if (!active) throw NotFound("this server has no AWS certificate authority");
    if (const auto uses = managedUses(); !uses.empty() && authorityOpens()) {
        std::string names;
        for (const auto& use : uses) names += (names.empty() ? "" : ", ") + use.label;
        throw Conflict("the AWS certificate authority is in use by " + names + "; replace it with vh aws authority rotate");
    }
    if (!confirmed)
        throw NeedsConfirmation("aws_authority_remove",
                                "Remove this server's AWS certificate authority? Its trust anchor in AWS stops working, "
                                "and the next setup starts with a new certificate");
    authority::remove();
    aws::sessions().forgetAll();
    auditAuthority(actor, "remove", "removed the AWS certificate authority", {{"fingerprint", active->fingerprint}});
}

std::string trustAnchorCommands(const Status& status) {
    if (!status.active) return {};
    const auto bundle = status.active->certificate_pem + (status.next ? status.next->certificate_pem : std::string{});
    std::string out;
    for (const auto& arn : status.trust_anchors) out += aws::setup::updateTrustAnchorCommands(arn, bundle);
    return out;
}

void to_json(nlohmann::json& j, const Setup& s) {
    j = {{"subject", s.subject},
         {"region", s.region},
         {"console_url", s.console_url.empty() ? nlohmann::json(nullptr) : nlohmann::json(s.console_url)},
         {"commands", s.commands},
         {"existing", s.existing}};
}

Setup setup(const Actor& actor, const SetupRequest& req) {
    requireSetup(actor);
    Setup out;
    aws::setup::Input in;
    const auto nodeId = db::query::device::Devices::nodeId();
    if (req.email == req.key.has_value()) throw Invalid("name an API key, or ask for SES email");
    if (req.email) {
        if (!actor->isSuperAdmin()) throw Denied("operator email administration requires super-admin");
        out.subject = aws::subjectForEmail(nodeId);
        out.region = req.region.value_or(vh::config::Registry::get().email.ses.region);
    } else {
        api_keys::APIKeyPtr key;
        try {
            key = api_keys::get(actor, *req.key);
        } catch (const Error&) {
            // An id names a key that must exist and be the actor's to see. A name that isn't (NotFound, or somebody
            // else's key) is the name of a key still to be created.
            if (std::holds_alternative<unsigned int>(*req.key)) throw;
        }
        if (key) {
            if (key->cloudIssued() || key->provider != vault::model::S3Provider::AWS)
                throw Invalid("API key '" + key->name + "' is not an AWS key of your own; IAM Roles Anywhere is an AWS "
                              "feature");
            out.existing = true;
            in.key_id = key->id;
            in.key_name = key->name;
            out.subject = key->roles_anywhere && !key->roles_anywhere->subject.empty()
                              ? key->roles_anywhere->subject
                              : aws::subjectForKey(nodeId, key->user_id, key->name);
            if (!req.region && key->region != "auto") out.region = key->region;
            if (const auto buckets = db::query::vault::APIKey::listBucketsUsingKey(key->id);
                !req.bucket && buckets.size() == 1)
                in.bucket = buckets.front();
        } else {
            in.key_name = std::get<std::string>(*req.key);
            if (in.key_name->empty()) throw Invalid("the API key's name cannot be empty");
            out.subject = aws::subjectForKey(nodeId, actor->id, *in.key_name);
        }
        if (req.region) out.region = *req.region;
        if (out.region.empty()) out.region = "us-east-1";
    }
    if (req.bucket) in.bucket = req.bucket;
    in.create_bucket = req.create_bucket;
    in.certificate_pem = authority::ensure(clockNow()).certificate_pem;
    in.subject = out.subject;
    in.region = out.region;
    for (const auto& use : managedUses())
        if (use.config.sessionRegion() == out.region) in.trust_anchor_arn = use.config.trust_anchor_arn;
    try {
        out.commands = aws::setup::commands(in);
        out.console_url = aws::setup::consoleUrl(in);
        out.finish = aws::setup::finishCommand(in);
    } catch (const std::invalid_argument& e) {
        throw Invalid(e.what());
    }
    return out;
}

}
