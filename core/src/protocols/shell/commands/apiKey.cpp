#include "protocols/shell/commands/all.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "protocols/shell/Router.hpp"
#include "vault/model/APIKey.hpp"
#include "rbac/identities/User.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/util/rolesAnywhere.hpp"
#include "protocols/shell/util/runOp.hpp"
#include "protocols/shell/util/secretInput.hpp"
#include "ops/APIKeys.hpp"
#include "runtime/Deps.hpp"
#include "usage/include/UsageManager.hpp"
#include "CommandUsage.hpp"

#include <nlohmann/json.hpp>



using namespace vh;
using namespace vh::protocols::shell;
using namespace vh::vault::model;


// CLI provider spellings (the web sends display names; both map to the same S3Provider).
static S3Provider s3_provider_from_shell_input(const std::string &str) {
    if (str == "aws") return S3Provider::AWS;
    if (str == "cloudflare-r2") return S3Provider::CloudflareR2;
    if (str == "wasabi") return S3Provider::Wasabi;
    if (str == "backblaze-b2") return S3Provider::BackblazeB2;
    if (str == "digitalocean") return S3Provider::DigitalOcean;
    if (str == "minio") return S3Provider::MinIO;
    if (str == "ceph") return S3Provider::Ceph;
    if (str == "storj") return S3Provider::Storj;
    if (str == "other") return S3Provider::Other;
    throw ops::Invalid("invalid provider '" + str + "' (aws, cloudflare-r2, wasabi, backblaze-b2, digitalocean, minio, ceph, storj, other)");
}

// CLI syntax only: a numeric positional names a key by id, anything else by name.
static ops::api_keys::Ref apiKeyCliRef(const std::string &nameOrId) {
    if (const auto id = parseUInt(nameOrId)) return *id;
    return nameOrId;
}

static CommandResult handleListAPIKeys(const CommandCall &call) {
    const auto usage = resolveUsage({"api-key", "list"});
    validatePositionals(call, usage);
    const bool json = hasFlag(call, "json");

    return runOp("api-key list", [&] { return ops::api_keys::list(call.user, parseListQuery(call)); },
        [&](const auto &keys) {
            if (!json) return to_string(keys);
            auto out = nlohmann::json(keys).dump(4);
            out.push_back('\n');
            return out;
        });
}

constexpr auto* kSecretKey = "the secret key";
constexpr auto* kEitherSignIn = "a key uses either IAM Roles Anywhere or an access key, not both";

static std::string askSecretKey(const CommandCall& call, const std::string& command) {
    return secret_input::ask(call, kSecretKey, "Secret key:", command);
}

static CommandResult handleCreateAPIKey(const CommandCall &call) {
    const auto usage = resolveUsage({"api-key", "create"});
    validatePositionals(call, usage);

    return runOp("api-key create", [&] {
        const std::string command = "api-key create <name> --provider <provider> --access <access-key> --endpoint <url>";
        secret_input::refuseValue(call, "secret", kSecretKey, command);
        const auto provider = optVal(call, usage->resolveRequired("provider")->option_tokens);
        ops::api_keys::Create req{
            .name = call.positionals[0],
            .provider = s3_provider_from_shell_input(provider.value_or("")),
            .access_key = optVal(call, usage->resolveOptional("access")->option_tokens).value_or(""),
            .endpoint = optVal(call, usage->resolveOptional("endpoint")->option_tokens).value_or(""),
            .region = optVal(call, usage->resolveOptional("region")->option_tokens).value_or("auto"),
            .roles_anywhere = rolesAnywhereFromOptions(call)
        };
        const bool accessKey = !req.access_key.empty() || hasKey(call, "secret");
        if (req.roles_anywhere && accessKey) throw ops::Invalid(kEitherSignIn);
        // AWS without credentials on the command line: Roles Anywhere is what to use.
        if (req.provider == S3Provider::AWS && !req.roles_anywhere && !accessKey) {
            if (!call.io)
                throw ops::Invalid("an AWS key needs --setup-code (`vh aws setup " + req.name +
                                   "` prints the link that makes one), or --access and --endpoint for an access key, "
                                   "whose secret key is then asked for");
            req.roles_anywhere = setUpRolesAnywhere(
                call, {.key = req.name,
                       .region = req.region == "auto" ? std::nullopt : std::optional(req.region)});
        }
        if (!req.roles_anywhere) {
            if (req.access_key.empty() || req.endpoint.empty())
                throw ops::Invalid("an access key needs --access and --endpoint; its secret key is then asked for");
            req.secret_access_key = askSecretKey(call, command);
        }
        return ops::api_keys::create(call.user, req);
    }, [](const auto &key) {
        std::string out = "Successfully created API key!\n" + to_string(key);
        if (key->provider == S3Provider::AWS && !key->rolesAnywhere()) out += std::string(kAccessKeyWarning) + "\n";
        return out;
    });
}

static CommandResult handleUpdateAPIKey(const CommandCall &call) {
    const auto usage = resolveUsage({"api-key", "update"});
    validatePositionals(call, usage);

    return runOp("api-key update", [&] {
        const std::string command = "api-key update <key> --secret";
        secret_input::refuseValue(call, "secret", kSecretKey, command);
        const auto ref = apiKeyCliRef(call.positionals[0]);
        const auto option = [&](const char* name) { return optVal(call, usage->resolveOptional(name)->option_tokens); };
        ops::api_keys::Update req{
            .name = option("name"),
            .access_key = option("access"),
            .endpoint = option("endpoint"),
            .region = option("region"),
            .roles_anywhere = rolesAnywhereFromOptions(call, ops::api_keys::get(call.user, ref)->roles_anywhere)
        };
        if (const auto provider = option("provider")) req.provider = s3_provider_from_shell_input(*provider);
        const bool secret = hasKey(call, "secret");
        if (!req.name && !req.provider && !req.access_key && !secret && !req.endpoint && !req.region &&
            !req.roles_anywhere)
            throw ops::Invalid("nothing to change; see vh api-key update --help");
        if (req.roles_anywhere && (secret || req.access_key)) throw ops::Invalid(kEitherSignIn);
        if (secret) req.secret_access_key = askSecretKey(call, command);
        return ops::api_keys::update(call.user, ref, req);
    }, [](const auto &key) {
        std::string out = "API key updated.\n" + to_string(key);
        if (key->provider == S3Provider::AWS && !key->rolesAnywhere()) out += std::string(kAccessKeyWarning) + "\n";
        return out;
    });
}

static CommandResult handleDeleteAPIKey(const CommandCall &call) {
    const auto usage = resolveUsage({"api-key", "delete"});
    validatePositionals(call, usage);
    return runOp("api-key delete", [&] { return ops::api_keys::remove(call.user, apiKeyCliRef(call.positionals[0])); },
        [](const auto &key) { return "API key deleted successfully: " + std::to_string(key->id) + "\n"; });
}

static CommandResult handleAPIKeyInfo(const CommandCall &call) {
    const auto usage = resolveUsage({"api-key", "info"});
    validatePositionals(call, usage);
    return runOp("api-key info", [&] { return ops::api_keys::get(call.user, apiKeyCliRef(call.positionals[0])); },
        [](const auto &key) { return to_string(key); });
}

static bool isAPIKeyMatch(const std::string &cmd, const std::string_view input) {
    return isCommandMatch({"api-key", cmd}, input);
}

static CommandResult handle_key(const CommandCall &call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());

    const auto [sub, subcall] = descend(call);

    if (isAPIKeyMatch("list", sub)) return handleListAPIKeys(subcall);
    if (isAPIKeyMatch("create", sub)) return handleCreateAPIKey(subcall);
    if (isAPIKeyMatch("update", sub)) return handleUpdateAPIKey(subcall);
    if (isAPIKeyMatch("delete", sub)) return handleDeleteAPIKey(subcall);
    if (isAPIKeyMatch("info", sub)) return handleAPIKeyInfo(subcall);

    return unknownSubcommand(call, sub);
}

void commands::registerAPIKeyCommands(const std::shared_ptr<Router> &r) {
    const auto usageManager = runtime::Deps::get().shellUsageManager;
    r->registerCommand(usageManager->resolve("api-key"), handle_key);
}
