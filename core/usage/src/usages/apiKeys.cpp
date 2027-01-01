#include "usages.hpp"
#include "ArgsGenerator.hpp"

using namespace vh::protocols::shell;

namespace vh::protocols::shell::aku {

static std::shared_ptr<CommandUsage> buildBaseUsage(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    return cmd;
}

std::string usage_provider() {
    const std::vector<std::string> providers = {
        "aws", "cloudflare-r2", "wasabi", "backblaze-b2", "digitalocean",
        "minio", "ceph", "storj", "other"
    };
    std::string options = "provider options: [";
    for (const auto& opt : providers) options += opt + " | ";
    options.pop_back(); // remove last space
    options.pop_back(); // remove last '|'
    options += "]";
    return options;
}

static const auto keyNamePos = Positional::Alias("api_key_name", "Name for the new API key", "name");
static const auto keyNameOpt = Optional::Mirrored("api_key_name", "Name for the new API key", "name");
static const auto accessKey = Optional::Single(
    "access_key", "Access key for the S3 provider (AWS: prefer IAM Roles Anywhere)", "access", "accessKey");
static const auto secretKey = Flag::Alias("secret_key", "Ask for the access key's secret key; --access asks for it too", "secret");
static const auto newSecretKey = Flag::Alias("secret_key", "Ask for a new secret key", "secret");
static const auto provider = Option::Mirrored("s3_provider", "S3 provider (" + usage_provider() + ")", "provider");
static const auto endpoint = Optional::Multi(
    "endpoint", "Endpoint URL of the S3 provider (required with an access key; Roles Anywhere uses the region's)",
    {"endpoint", "url"}, {"endpoint"});
static const auto newProvider = Optional::Mirrored("s3_provider", "S3 provider (" + usage_provider() + ")", "provider");
static const auto newName = Optional::Same("name", "New name");
static const auto newRegion = Optional::Same("region", "Region for the S3 provider");
static const auto editPos = Positional::WithAliases("api_key", "ID or name of the API key", {"id", "api_key_id"});
static const auto region = Optional::Same("region", "Region for the S3 provider", "auto");
static const auto apiKeyPos = Positional::WithAliases("api_key", "ID of the API key to delete", {"id", "api_key_id"});

std::vector<Optional> rolesAnywhereOptions() {
    return {Optional::Single("setup_code", "SetupCode AWS shows after vh aws setup, instead of the three ARNs",
                             "setup-code", "code"),
            Optional::Single("trust_anchor", "IAM Roles Anywhere trust anchor ARN (vh aws setup prints how to make one)",
                             "trust-anchor", "arn"),
            Optional::Single("profile", "IAM Roles Anywhere profile ARN", "profile", "arn"),
            Optional::Single("role", "ARN of the IAM role to use", "role", "arn"),
            Optional::Single("duration", "Session length in seconds, 900 to 43200 (default: the profile's own)",
                             "duration", "seconds"),
            Optional::Single("certificate", "PEM certificate file of your own PKI, instead of the certificates Vaulthalla "
                                            "issues", "certificate", "file"),
            Optional::Single("private_key", "PEM private key file for --certificate (mode 0600)", "private-key", "file"),
            Optional::Single("chain", "PEM file with the intermediate certificates of --certificate", "chain", "file")};
}

Flag managedCertificatesFlag() {
    return Flag::Alias("managed", "Go back from certificate files to the certificates Vaulthalla issues", "managed");
}

static std::vector<Optional> withRolesAnywhere(const std::vector<Optional>& others) {
    auto out = rolesAnywhereOptions();
    out.insert(out.end(), others.begin(), others.end());
    return out;
}

static std::shared_ptr<CommandUsage> list(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"list", "ls"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "List all API keys in the system.";
    cmd->optional_flags = { jsonFlag };
    cmd->optional = listQueryOptions();
    cmd->examples = {
        {"vh api-keys", "List all API keys in the system."},
        {"vh api-key", "List all API keys in the system (using alias)."},
        {"vh aku", "List all API keys in the system (using shortest alias)."},
        {"vh api-keys --json", "List all API keys in JSON format."}
    };
    return cmd;
}

std::shared_ptr<CommandUsage> create(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"create", "new", "add", "mk"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Create a new API key for accessing S3 storage. For AWS use IAM Roles Anywhere: temporary "
                       "credentials instead of an access key that never expires. The secret key of an access key is typed at a "
                       "terminal or read from standard input, never an argument. In a terminal, --provider aws alone asks for "
                       "what it needs and prints a link that does the AWS side.";
    cmd->positionals = { keyNamePos };
    cmd->required = { provider };
    cmd->optional = withRolesAnywhere({accessKey, endpoint, region});
    cmd->optional_flags = { secretKey };
    cmd->examples = {
        {"vh api-key create archive --provider aws",
         "Create the AWS key 'archive': opens with a link that sets up AWS, then asks for the code it shows."},
        {"vh api-key create archive --provider aws --setup-code <code>",
         "The same in two steps, with the code from vh aws setup archive."},
        {"vh api-key create mykey --access <accessKey> --provider aws --endpoint https://s3.us-east-1.amazonaws.com --region us-east-1",
         "Create an AWS key from an IAM user's access key (not recommended); asks for its secret key."},
        {"vh api-key mk r2key --access <accessKey> --provider cloudflare-r2 --endpoint https://<account_id>.r2.cloudflarestorage.com < r2.secret",
         "Create a new API key named 'r2key' for Cloudflare R2, with the secret key in a file."}
    };
    return cmd;
}

std::shared_ptr<CommandUsage> update(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"update", "set", "edit"};
    cmd->effect = CommandEffect::Write;
    cmd->description = "Change an API key in place: its vaults stay bound to it. The new credentials are checked before "
                       "anything is saved. The Roles Anywhere options turn an AWS access key into a Roles Anywhere key and "
                       "delete its stored secret; --access with --secret turns it back.";
    cmd->positionals = { editPos };
    cmd->optional = withRolesAnywhere({accessKey, newName, newProvider, endpoint, newRegion});
    cmd->optional_flags = { newSecretKey, managedCertificatesFlag() };
    cmd->examples = {
        {"vh api-key update 42 --setup-code <code>",
         "Convert the AWS key with ID 42 to IAM Roles Anywhere, with the code from vh aws setup 42."},
        {"vh api-key update archive --duration 3600", "Change the session length of a Roles Anywhere key."},
        {"vh api-key update b2-main --access <accessKey> --secret", "Replace a key's credentials; asks for the new secret key."}
    };
    return cmd;
}

std::shared_ptr<CommandUsage> remove(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"delete", "remove", "del", "rm"};
    cmd->effect = CommandEffect::Destructive;
    cmd->description = "Delete an existing API key by ID.";
    cmd->positionals = { apiKeyPos };
    cmd->examples = {
        {"vh api-key delete 42", "Delete the API key with ID 42."},
        {"vh api-key rm 42", "Delete the API key with ID 42 (using alias)."}
    };
    return cmd;
}

std::shared_ptr<CommandUsage> info(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"info", "show", "get"};
    cmd->effect = CommandEffect::Read;
    cmd->description = "Display detailed information about an API key.";
    cmd->positionals = { apiKeyPos };
    cmd->examples = {
        {"vh api-key info 42", "Show information for the API key with ID 42."},
        {"vh api-key show 42", "Show information for the API key with ID 42 (using alias)."}
    };
    return cmd;
}

std::shared_ptr<CommandUsage> base(const std::weak_ptr<CommandUsage>& parent) {
    auto cmd = buildBaseUsage(parent);
    cmd->aliases = {"api-key", "aku", "ak"};
    cmd->pluralAliasImpliesList = true;
    cmd->description = "Manage a single API key.";

    const auto listCmd = list(cmd->weak_from_this());
    const auto createCmd = create(cmd->weak_from_this());
    const auto updateCmd = update(cmd->weak_from_this());
    const auto removeCmd = remove(cmd->weak_from_this());
    const auto infoCmd = info(cmd->weak_from_this());

    const auto createMultiple = TestCommandUsage::Multiple(createCmd);
    const auto createSingle = TestCommandUsage::Single(createCmd);
    const auto removeSingle = TestCommandUsage::Single(removeCmd);
    const auto removeMultiple = TestCommandUsage::Multiple(removeCmd);
    const auto infoSingle = TestCommandUsage::Single(infoCmd);

    listCmd->test_usage.setup = { createMultiple };
    listCmd->test_usage.teardown = { removeMultiple };

    createCmd->test_usage.lifecycle = { infoSingle };
    createCmd->test_usage.teardown = { removeSingle };

    removeCmd->test_usage.setup = { createSingle };

    infoCmd->test_usage.setup = { createMultiple };
    infoCmd->test_usage.teardown = { removeMultiple };

    cmd->subcommands = { listCmd, createCmd, updateCmd, removeCmd, infoCmd };
    return cmd;
}

std::shared_ptr<CommandBook> get(const std::weak_ptr<CommandUsage>& parent) {
    const auto book = std::make_shared<CommandBook>();
    book->title = "API Key Commands";
    book->root = base(parent);
    return book;
}

}
