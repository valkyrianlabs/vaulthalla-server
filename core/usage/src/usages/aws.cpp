#include "usages.hpp"

using namespace vh::protocols::shell;

// `vh aws ...`: IAM Roles Anywhere, how Vaulthalla signs in to AWS without a long-lived access key.
namespace vh::protocols::shell::aws_book {

namespace {

std::shared_ptr<CommandUsage> awsNode(const std::weak_ptr<CommandUsage>& parent, std::vector<std::string> aliases,
                                      const CommandEffect effect, std::string description) {
    const auto cmd = std::make_shared<CommandUsage>();
    cmd->parent = parent;
    cmd->aliases = std::move(aliases);
    cmd->effect = effect;
    cmd->description = std::move(description);
    return cmd;
}

std::shared_ptr<CommandUsage> setup(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = awsNode(parent, {"setup"}, CommandEffect::Write,
                             "Print a link that sets up AWS for an API key, or SES email, to sign in with IAM Roles "
                             "Anywhere. It opens the AWS console with everything filled in; AWS then shows the code to "
                             "finish with. Vaulthalla never sees your AWS sign-in. Creates this server's certificate when "
                             "it has none.");
    cmd->positionals = {Positional::Same("api_key", "ID or name of an API key to convert, or the name of one to create; "
                                                    "leave it out with --email")};
    cmd->optional = {Optional::Same("region", "AWS region (default: the key's, or SES email's)"),
                     Optional::Same("bucket", "Bucket the key may use")};
    cmd->optional_flags = {
        Flag::Alias("create_bucket", "Let AWS create the bucket too (private)", "create-bucket"),
        Flag::Alias("email", "Set up SES email instead of an API key", "email"),
        Flag::Alias("commands", "Print AWS CLI commands instead of the link", "commands"),
        Flag::Alias("template", "Print the CloudFormation template behind the link, and nothing else", "template"),
        jsonFlag};
    cmd->examples = {
        {"vh aws setup archive --region us-east-1 --bucket my-bucket", "Prepare a new key named 'archive'."},
        {"vh aws setup archive --region us-east-1 --bucket new-bucket --create-bucket", "The same, with a new bucket."},
        {"vh aws setup 42", "Prepare the conversion of the access key with ID 42."},
        {"vh aws setup --email --region us-east-1", "Prepare SES email."}};
    return cmd;
}

std::shared_ptr<CommandUsage> authority(const std::weak_ptr<CommandUsage>& parent) {
    const auto cmd = awsNode(parent, {"authority", "ca"}, CommandEffect::Unset,
                             "This server's certificate authority for AWS: the certificate your trust anchor holds. "
                             "Vaulthalla issues a fresh certificate from it for every AWS session.");
    const auto show = awsNode(cmd, {"show", "info"}, CommandEffect::Read,
                              "Show the certificate's name, SHA-256 fingerprint and expiry, and what signs in with it.");
    show->optional_flags = {Flag::Alias("pem", "Print only the certificate (both, while a rotation waits)", "pem"), jsonFlag};
    show->examples = {{"vh aws authority show", "Show the certificate and what uses it."},
                      {"vh aws authority show --pem", "Print the PEM certificate for a trust anchor."}};
    const auto rotate = awsNode(cmd, {"rotate"}, CommandEffect::Write,
                                "Make a new certificate authority and print the AWS command that adds it to your trust "
                                "anchor. The old one stays in use until vh aws authority confirm. Super admins only.");
    rotate->optional_flags = {jsonFlag};
    rotate->examples = {{"vh aws authority rotate", "Start replacing the certificate."}};
    const auto confirm = awsNode(cmd, {"confirm"}, CommandEffect::Write,
                                 "Switch to the new certificate authority after AWS accepted a session with it for every "
                                 "key that uses it. Super admins only.");
    confirm->optional_flags = {jsonFlag};
    confirm->examples = {{"vh aws authority confirm", "Finish the rotation."}};
    const auto cancel = awsNode(cmd, {"cancel"}, CommandEffect::Write,
                                "Drop the new certificate authority of an unfinished rotation. Super admins only.");
    cancel->optional_flags = {jsonFlag};
    cancel->examples = {{"vh aws authority cancel", "Keep the old certificate."}};
    const auto remove = awsNode(cmd, {"remove", "delete"}, CommandEffect::Destructive,
                                "Delete the certificate authority. Refused while a key or SES email uses it. Super admins "
                                "only; asks to confirm.");
    remove->optional_flags = {Flag::Alias("yes", "Do not ask to confirm", "yes")};
    remove->examples = {{"vh aws authority remove", "Delete it (asks to confirm)."}};
    cmd->subcommands = {show, rotate, confirm, cancel, remove};
    return cmd;
}

}

std::shared_ptr<CommandBook> get(const std::weak_ptr<CommandUsage>& parent) {
    const auto book = std::make_shared<CommandBook>();
    book->title = "AWS Commands";
    const auto root = awsNode(parent, {"aws"}, CommandEffect::Unset,
                              "Sign in to AWS with IAM Roles Anywhere: temporary credentials instead of long-lived access "
                              "keys, for AWS API keys and SES email.");
    root->subcommands = {setup(root), authority(root)};
    book->root = root;
    return book;
}

}
