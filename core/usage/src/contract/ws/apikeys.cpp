// ws book: storage.apiKey.* (core/src/protocols/ws/handler/vault/APIKeys.cpp → ops::api_keys) and aws.setup
// (core/src/protocols/ws/handler/Aws.cpp → ops::aws_authority).

#include "fields.hpp"

namespace vh::contract::ws::detail {

namespace {

std::vector<std::string> apiKeyProviders() {
    return {"AWS", "Cloudflare R2", "Wasabi", "Backblaze B2", "DigitalOcean", "MinIO", "Ceph", "Storj", "Other"};
}

WsField apiKeyIdPayload() { return uinteger("id").gen(gen::ref("api_key", {"id"})).desc("API key id."); }

// Members of a configuration: the APIKey model's, minus what the server sets (subject).
WsField rolesAnywherePayload() {
    return object("roles_anywhere", "RolesAnywhere").opt().nullable().desc(
        "AWS only: sign in with IAM Roles Anywhere instead of access_key and secret_access_key. subject is the server's to "
        "set and is ignored here; certificate files need a super admin.");
}

WsField apiKeyObject() { return object("api_key", "APIKey").desc("Metadata only: the secret is never returned."); }

}

std::vector<WsCommandUsage> apiKeyCommands() {
    using namespace std::chrono_literals;
    std::vector<WsCommandUsage> out;

    out.push_back({
        .command = "storage.apiKey.add",
        .description = "Store an upstream S3 API key after checking the credentials against the provider (skipped in "
                       "test mode). owner_id defaults to the caller; creating one for someone else needs the users/"
                       "admins keys permission.",
        .payload = {str("name").gen(gen::freshName("key_")),
                    str("provider").oneOf(apiKeyProviders()).gen(gen::constant("AWS")),
                    str("access_key").opt().nullable().gen(gen::pattern("AKIA{A}{A}{A}{A}{9}{9}{9}{9}"))
                        .desc("Required without roles_anywhere."),
                    str("secret_access_key").opt().nullable().gen(gen::bytes(32, 40))
                        .desc("Required without roles_anywhere."),
                    str("endpoint").opt().nullable().gen(gen::constant("https://s3.us-east-2.amazonaws.com"))
                        .desc("Required without roles_anywhere, which defaults to the region's S3 endpoint."),
                    str("region").opt().desc("Defaults to \"auto\"; with roles_anywhere to the trust anchor's region."),
                    rolesAnywherePayload(),
                    uinteger("owner_id").opt().nullable().gen(gen::ref("user", {"id"}))},
        .response = {apiKeyObject()},
        .refusal_codes = opsRefusals(),
        .client_timeout = 60s,
    });

    out.push_back({
        .command = "storage.apiKey.update",
        .description = "Edit a key in place (same id, so bound vaults keep their binding; their engines are rebuilt). "
                       "Absent or null members keep their value; an empty secret_access_key keeps the sealed secret. "
                       "The resulting credentials are re-checked like add. roles_anywhere turns an AWS access key into a "
                       "Roles Anywhere key and deletes its stored secret; access_key with secret_access_key turns it back.",
        .payload = {apiKeyIdPayload(),
                    str("name").opt().nullable(),
                    str("provider").opt().nullable().oneOf(apiKeyProviders()),
                    str("access_key").opt().nullable(),
                    str("secret_access_key").opt().nullable(),
                    str("endpoint").opt().nullable(),
                    str("region").opt().nullable(),
                    rolesAnywherePayload()},
        .response = {apiKeyObject()},
        .refusal_codes = opsRefusals(),
        .client_timeout = 60s,
    });

    out.push_back({
        .command = "storage.apiKey.remove",
        .description = "Delete a key. Refused (invalid, naming the vaults) while a vault uses it, and (conflict) while "
                       "it operates an event subscription. The answer carries no data.",
        .payload = {apiKeyIdPayload()},
        .response = {},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "storage.apiKey.list",
        .description = "The API keys the caller may view (metadata only).",
        .input = "none",
        .response = {objectArray("keys", "APIKey")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "storage.apiKey.get",
        .description = "One API key's metadata.",
        .payload = {apiKeyIdPayload()},
        .response = {apiKeyObject()},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    out.push_back({
        .command = "aws.setup",
        .description = "How to prepare IAM Roles Anywhere in AWS for an API key (existing or still to be created) or, for a "
                       "super admin, for SES email: a link that opens the AWS console with everything filled in, and the "
                       "same as AWS CLI commands. The server runs neither, and creates its certificate authority when it "
                       "has none.",
        .payload = {str("name").opt().nullable().gen(gen::freshName("key_"))
                        .desc("The API key's name. Exactly one of name, id and email."),
                    uinteger("id").opt().nullable().desc("An existing API key's id."),
                    boolean("email").opt().desc("SES email instead of a key."),
                    str("region").opt().nullable(),
                    str("bucket").opt().nullable().desc("Limits the S3 permissions; otherwise a placeholder."),
                    boolean("create_bucket").opt().desc("The setup creates the bucket too.")},
        .response = {str("subject").desc("The certificate common name the AWS role's trust policy pins."),
                     str("region"),
                     str("console_url").nullable().desc("Opens the AWS console on the filled-in setup. When it is done, "
                                                        "AWS shows a SetupCode holding the three ARNs. Null in a "
                                                        "partition without it."),
                     str("commands").desc("Shell text."),
                     boolean("existing").desc("The key exists already: the setup converts it.")},
        .refusal_codes = opsRefusals(),
        .client_timeout = kDefaultTimeout,
    });

    return out;
}

}
