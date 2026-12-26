#include "ops/Error.hpp"
#include "protocols/shell/commands/vault.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "runtime/Deps.hpp"
#include "sync/vault_manifest/Replicas.hpp"
#include "CommandUsage.hpp"

#include "db/query/vault/Deletion.hpp"
#include "db/query/vault/Key.hpp"
#include "json/Bounded.hpp"
#include "ops/Vaults.hpp"
#include "ops/RecoveryRecipients.hpp"
#include "ops/VaultKeys.hpp"
#include "vault/RecoveryEnvelopes.hpp"
#include "fs/ops/file.hpp"
#include "vault/RemoteAttach.hpp"
#include "vault/RemoteFill.hpp"
#include "storage/CloudEngine.hpp"
#include "storage/RemoteAccess.hpp"
#include "vault/Retention.hpp"
#include "vault/model/Deletion.hpp"
#include "vault/model/Key.hpp"

#include "log/Registry.hpp"
#include "sync/Controller.hpp"

#include "storage/Manager.hpp"
#include "storage/Engine.hpp"

#include "vault/EncryptionManager.hpp"
#include "crypto/encryptors/GPG.hpp"
#include "crypto/util/encrypt.hpp"
#include "db/encoding/timestamp.hpp"

#include "vault/model/Vault.hpp"
#include "vault/model/APIKey.hpp"
#include "rbac/identities/User.hpp"

#include "config/Registry.hpp"
#include "CommandUsage.hpp"
#include "usages.hpp"

#include "rbac/permission/admin/Keys.hpp"

#include <algorithm>
#include <optional>
#include <string>
#include <vector>
#include <memory>
#include <fstream>
#include <sodium.h>

using namespace vh;
using namespace vh::protocols::shell;
using namespace vh::protocols::shell::commands::vault;


static CommandResult handle_key_encrypt_and_response(const CommandCall& call,
                                                     const nlohmann::json& output,
                                                     const std::shared_ptr<CommandUsage>& usage) {
    const auto outputOpt = optVal(call, usage->resolveOptional("output")->option_tokens);

    if (const auto recipientOpt = optVal(call, usage->resolveOptional("recipient")->option_tokens)) {
        if (recipientOpt->empty()) return invalid("vault keys export: --recipient requires a value");
        if (!outputOpt) return invalid("vault keys export: --recipient requires --output to specify the output file");

        if (const auto pathError = secretOutputPathError(*outputOpt)) return invalid("vault keys export: " + *pathError);

        try {
            writePrivateFile(*outputOpt, ""); // pre-create 0600 so gpg's output never exists with a looser mode
            const auto warnings = crypto::encryptors::GPG::encryptToFile(output, *recipientOpt, *outputOpt);
            restrictToOwner(*outputOpt);
            std::string text = "Vault key successfully encrypted and saved to " + *outputOpt;
            for (const auto& w : warnings) text += "\n" + w;
            return ok(text);
        } catch (const std::exception& e) {
            return invalid("vault keys export: failed to encrypt vault key: " + std::string(e.what()));
        }
    }

    if (outputOpt) {
        if (const auto pathError = secretOutputPathError(*outputOpt)) return invalid("vault keys export: " + *pathError);
        log::Registry::audit()->warn(
            "[shell::handle_key_encrypt_and_response] No recipient specified, saving unencrypted key(s) to " + *
            outputOpt);
        try {
            writePrivateFile(*outputOpt, output.dump(4)); // mode 0600, symlinks refused
            return {0, "Vault key(s) successfully saved to " + *outputOpt,
                    "\nWARNING: No recipient specified, key(s) are unencrypted.\n"
                    "\nConsider using --recipient with a GPG fingerprint to encrypt the key(s) before saving."};
        } catch (const std::exception& e) {
            return invalid("vault keys export: failed to write to output file: " + std::string(e.what()));
        }
    }

    log::Registry::audit()->warn(
        "[shell::handle_key_encrypt_and_response] No recipient specified, returning unencrypted key(s)");
    return {0, output.dump(4),
            "\nWARNING: No recipient specified, key(s) are unencrypted.\n"
            "\nConsider using --recipient with a GPG fingerprint along with --output\nto securely encrypt the key(s) to an output file."};
}


namespace keys_ops = vh::ops::vault_keys;

// D4: the local CLI may take key bytes; an MCP client (/mcp or a `vh mcp` call) may not.
static keys_ops::Channel cli_channel() {
    return AgentCallScope::active() ? keys_ops::Channel::Agent : keys_ops::Channel::Cli;
}

// The vault a key command names: a live vault (with or without a running engine), else a deleted one within its key
// retention window (by id or name, #162). Empty with `error` set when neither matches.
static std::optional<unsigned int> resolve_key_vault(const CommandCall& call, const std::shared_ptr<CommandUsage>& usage,
                                                     const std::string& errPrefix, std::string& error) {
    const auto& arg = call.positionals[0];
    const auto lookup = resolveVault(call, arg, usage, errPrefix);
    if (lookup && lookup.ptr) return lookup.ptr->id;
    try {
        std::optional<unsigned int> ownerId;
        if (optVal(call, usage->resolveOptional("owner")->option_tokens)) ownerId = resolveOwner(call, usage)->id;
        return ops::vaults::findDeleted(call.user, arg, ownerId)->vault_id;
    } catch (const std::exception&) {
        error = lookup.error;
        return std::nullopt;
    }
}

static CommandResult export_one_key(const CommandCall& call, const std::shared_ptr<CommandUsage>& usage) {
    std::string error;
    const auto vaultId = resolve_key_vault(call, usage, "vault keys export", error);
    if (!vaultId) return invalid(error);
    const auto exported = keys_ops::exportVault(call.user, *vaultId, cli_channel());
    const auto result = handle_key_encrypt_and_response(call, keys_ops::toJson(exported, call.user->name()), usage);
    if (result.exit_code == 0) keys_ops::recordExport(exported);
    return result;
}

static CommandResult export_all_keys(const CommandCall& call, const std::shared_ptr<CommandUsage>& usage) {
    const auto all = keys_ops::exportAll(call.user, cli_channel());
    if (all.vaults.empty() && all.skipped.empty()) return invalid("vault keys export: no vaults found");

    nlohmann::json out = nlohmann::json::array();
    for (const auto& exported : all.vaults) out.push_back(keys_ops::toJson(exported, call.user->name()));
    auto result = handle_key_encrypt_and_response(call, out, usage);
    if (result.exit_code == 0)
        for (const auto& exported : all.vaults) keys_ops::recordExport(exported);
    for (const auto& skipped : all.skipped)
        result.stderr_text += "\nWARNING: not exported, the key can't be read on this host: " + skipped;
    if (!all.skipped.empty()) result.stderr_text += "\nRestore those keys with `vh vault keys import`.\n";
    return result;
}


static CommandResult handle_export_vault_keys(const CommandCall& call) {
    const auto usage = resolveUsage({"vault", "keys", "export"});
    validatePositionals(call, usage);
    try {
        if (call.positionals[0] == "all") return export_all_keys(call, usage);
        return export_one_key(call, usage);
    } catch (const ops::Error& e) {
        return invalid(std::string("vault keys export: ") + e.what());
    }
}

// Best effort: the parsed export's key strings are zeroed once the import is done with them.
static void wipe_keys(nlohmann::json& j) {
    if (j.is_array()) {
        for (auto& e : j) wipe_keys(e);
    } else if (j.is_object()) {
        for (auto it = j.begin(); it != j.end(); ++it) {
            if ((it.key() == "key" || it.key() == "recovery_seed") && it->is_string()) {
                auto& text = it->get_ref<std::string&>();
                std::fill(text.begin(), text.end(), '\0');
            } else {
                wipe_keys(*it);
            }
        }
    }
}

static std::string import_text(const keys_ops::ImportResult& r) {
    std::string out = fmt::format("Vault {} ('{}'){}: {}\n", r.vault_id, r.vault_name, r.deleted ? " [deleted]" : "",
                                  r.salvage ? "salvaged" : r.written ? "keys restored" : "nothing written");
    for (const auto& v : r.versions)
        out += fmt::format("  version {}: {} ({})\n", v.version, keys_ops::to_string(v.outcome), v.detail);
    if (const auto& s = r.salvage) {
        out += fmt::format("  salvage: {} file(s) re-encrypted under new key version {}, {} unrecoverable, {} skipped "
                           "(remote), {} deferred, {} failed\n", s->salvaged, s->new_version.value_or(0),
                           s->unrecoverable, s->skipped_remote, s->deferred, s->failed);
        for (const auto& f : s->failures)
            out += fmt::format("    {} {} (version {}): {}\n", f.kind, f.path, f.version, f.reason);
    }
    if (const auto& k = r.recovery_kit)
        out += fmt::format("  recovery kit: {} envelope(s) in the bucket, {} unwrapped, {} skipped (another recipient or "
                           "a reserved kind), {} rejected, {} ignored (not the recorded key){}\n",
                           k->envelopes, k->unwrapped, k->skipped, k->rejected, k->ignored,
                           k->root_consulted ? "; attestations from the manifest root" : "");
    out += r.key_available ? "  the vault's key is available on this host\n" : "";
    if (r.note) out += "  " + *r.note + "\n";
    return out;
}

static CommandResult handle_vault_keys_import(const CommandCall& call) {
    constexpr const auto* ERR = "vault keys import";
    const auto usage = resolveUsage({"vault", "keys", "import"});
    validatePositionals(call, usage);
    if (!call.input)
        return invalid(std::string(ERR) + ": no key file came with the request. vh reads --file on your side and sends "
                       "its contents; the daemon never opens it (is vh older than the daemon?)");
    const bool fromKit = optVal(call, usage->resolveOptional("recovery_kit")->option_tokens).has_value();
    if (fromKit && optVal(call, usage->resolveOptional("key_file")->option_tokens))
        return invalid(std::string(ERR) + ": --file and --recovery-kit can't be combined");
    nlohmann::json doc;
    try {
        doc = vh::bounded_json::parse(*call.input);
    } catch (const std::exception&) {
        if (fromKit) return invalid(std::string(ERR) + ": the file is not a JSON recovery kit");
        return invalid(std::string(ERR) + ": the file is not a JSON key export. Decrypt a GPG export first: gpg "
                       "--decrypt <file> | vh vault keys import <vault> --file - --confirm-name <vault name>");
    }
    struct Wipe {
        nlohmann::json& j;
        ~Wipe() { wipe_keys(j); }
    } wipe{doc};

    std::string error;
    const auto vaultId = resolve_key_vault(call, usage, ERR, error);
    if (!vaultId) return invalid(error);
    const bool json = hasFlag(call, usage->resolveFlag("json_output")->aliases);
    const auto confirmName = optVal(call, "confirm-name");
    const auto mode = hasFlag(call, usage->resolveFlag("salvage")->aliases) ? keys_ops::ImportMode::Salvage
                                                                            : keys_ops::ImportMode::Recover;
    const auto run = [&](const std::optional<std::string>& name) {
        return keys_ops::importKeys(call.user,
                                    {.vault_id = *vaultId, .keys = fromKit ? nullptr : &doc, .confirm_name = name,
                                     .mode = mode, .recovery_kit = fromKit ? &doc : nullptr},
                                    cli_channel());
    };

    try {
        keys_ops::ImportResult result;
        try {
            result = run(confirmName);
        } catch (const ops::NeedsConfirmation& e) {
            if (confirmName)
                return invalid(std::string(ERR) + ": --confirm-name is not the vault's name; nothing was written");
            if (!call.io) {
                noteConfirmationNeeded(e.code, {"--confirm-name"});
                return invalid(std::string(ERR) + ": " + e.what() +
                               "\nRe-run in a terminal, or pass --confirm-name <vault name>.");
            }
            const auto typed = call.io->prompt(std::string(e.what()) + "\nVault name: ", "");
            try {
                result = run(typed);
            } catch (const ops::NeedsConfirmation&) {
                return invalid(std::string(ERR) + ": that is not the vault's name; nothing was written");
            }
        }
        if (json) return ok(keys_ops::toJson(result).dump(4));
        return ok(import_text(result));
    } catch (const ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

static std::string status_text(const keys_ops::KeyStatus& s) {
    std::string out = fmt::format("Vault {} ('{}'){}\n", s.vault_id, s.vault_name, s.deleted ? " [deleted]" : "");
    out += fmt::format("  key version:   {}\n", s.version);
    out += fmt::format("  key check:     {}\n", s.key_check.value_or("unavailable"));
    if (s.unavailable_reason)
        out += "  unavailable:   " + *s.unavailable_reason + " (" + s.unavailable_detail.value_or("") + ")\n";
    if (s.exported_version)
        out += fmt::format("  exported:      version {}{}{}\n", *s.exported_version,
                           s.exported_at ? " at " + db::encoding::timestampToString(*s.exported_at) : std::string{},
                           *s.exported_version == s.version ? "" : " (stale: export the current version)");
    else
        out += "  exported:      never\n";
    out += fmt::format("  rotation:      {}\n", s.rotation_in_progress ? "in progress" : "none");
    for (const auto& n : s.needed_versions)
        out += fmt::format("  needed:        version {} ({}) {}\n", n.version, keys_ops::to_string(n.reason),
                           n.key_check.value_or("MISSING"));
    for (const auto& b : s.bucket_checkpoints)
        out += fmt::format("  manifest:      epoch {} in {} (bucket {} at {}){}\n", b.epoch, b.remote, b.bucket, b.endpoint,
                           b.at ? ", " + *b.at : std::string{});
    if (s.key_retain_until)
        out += "  key kept until " + db::encoding::timestampToString(*s.key_retain_until) + "\n";
    if (s.recovery.state != ::vh::vault::envelopes::kMaterialNotRequired || s.recovery.recipients > 0)
        out += fmt::format("  recovery:      {} ({} recipient(s){})\n", s.recovery.state, s.recovery.recipients,
                           s.recovery.export_current ? ", current export" : "");
    if (s.recovery.detail) out += "                 " + *s.recovery.detail + "\n";
    return out;
}

static CommandResult handle_vault_keys_status(const CommandCall& call) {
    const auto usage = resolveUsage({"vault", "keys", "status"});
    validatePositionals(call, usage);
    const bool json = hasFlag(call, usage->resolveFlag("json_output")->aliases);
    try {
        std::optional<unsigned int> vaultId;
        if (call.positionals[0] != "all") {
            std::string error;
            vaultId = resolve_key_vault(call, usage, "vault keys status", error);
            if (!vaultId) return invalid(error);
        }
        const auto statuses = keys_ops::status(call.user, vaultId);
        if (json) {
            nlohmann::json out = nlohmann::json::array();
            for (const auto& s : statuses) out.push_back(keys_ops::toJson(s));
            return ok(nlohmann::json{{"vaults", out}}.dump(4));
        }
        if (statuses.empty()) return ok("No vaults.");
        std::string out;
        for (const auto& s : statuses) out += status_text(s);
        return ok(out);
    } catch (const ops::Error& e) {
        return invalid(std::string("vault keys status: ") + e.what());
    }
}


static CommandResult handle_inspect_vault_key(const CommandCall& call) {
    constexpr const auto* ERR = "vault keys inspect";

    if (!call.user->isSuperAdmin()) {
        if (!call.user->encryptionKeysPerms().canView())
            return invalid("vault keys inspect: only super admins or users with view encryption keys permission can inspect vault keys");

        log::Registry::audit()->warn(
            "\n[shell::handle_inspect_vault_key] User {} called to inspect vault keys without super admin privileges\n"
            "WARNING: It is extremely dangerous to assign this permission to non super-admin users, proceed at your own risk.\n",
            call.user->name());
    }

    const auto usage = resolveUsage({"vault", "keys", "inspect"});
    validatePositionals(call, usage);

    const auto engLkp = resolveEngine(call, call.positionals[0], usage, ERR);
    if (!engLkp || !engLkp.ptr) return invalid(engLkp.error);
    const auto engine = engLkp.ptr;

    const auto vaultKey = db::query::vault::Key::getVaultKey(engine->vault->id);
    if (!vaultKey) return invalid("vault keys inspect: no key record found for vault ID " + std::to_string(engine->vault->id));

    const auto exported = db::query::vault::Key::exportRecord(engine->vault->id);
    return ok(generate_json_key_info_object(engine->vault, vaultKey, exported.version, exported.at).dump(4));
}


// What a rotation will send, fetch and rewrite (vault::remotes::estimateRotation).
static std::string rotation_estimate_text(const ::vh::vault::remotes::RotationEstimate& e) {
    using Part = ::vh::vault::remotes::RotationEstimate::Part;
    const auto counted = [](const Part& p) {
        return fmt::format("{} file(s) ({})", p.files, ::vh::fs::ops::bytesToSize(p.bytes));
    };
    const auto priced = [&](const Part& p) {
        return p.cost ? fmt::format("; about {} {}", *p.cost, e.currency) : std::string("; not priced");
    };
    std::string out = fmt::format("  vault holds:   {}\n", counted({.files = e.files, .bytes = e.bytes, .cost = {}}));
    for (const auto& b : e.buckets) {
        out += fmt::format("  remote {} (bucket {}, {}):\n    upload:      {}{}\n", b.name, b.bucket, b.state, counted(b.upload),
                           priced(b.upload));
        if (b.download.files)
            out += fmt::format("    download:    {} download(s) ({}) of files not on this server's disk, which its provider bills{}\n",
                               b.download.files, ::vh::fs::ops::bytesToSize(b.download.bytes), priced(b.download));
        if (b.archived.files) out += fmt::format("    archived:    {} are replaced by new objects\n", counted(b.archived));
        for (const auto& early : b.early)
            out += fmt::format("    early:       {} in {}: objects replaced before {} days are billed for the rest of them\n",
                               counted(early.part), early.storage_class, early.days);
        if (b.closed)
            out += "    waits:       it takes nothing now. The old key stays in use until it has caught up or is removed\n";
    }
    if (e.waiting_for_restore.files)
        out += fmt::format("  archived only: {} keep the old key until they are restored (vh fs restore)\n",
                           counted(e.waiting_for_restore));
    if (e.source_unavailable)
        out += fmt::format("  unreadable:    {} file(s): the bucket that has them can't be read now; they keep the old key until "
                           "it can\n", e.source_unavailable);
    if (e.missing) out += fmt::format("  missing:       {} file(s) are neither on disk nor in a bucket\n", e.missing);
    if (e.unpriced) out += "  not priced:    " + *e.unpriced + "\n";
    else out += "  Prices are list prices for requests and transfer, without any free tier, and without early-deletion charges.\n";
    return out;
}

static CommandResult handle_rotate_vault_keys(const CommandCall& call) {
    constexpr const auto* ERR = "vault keys rotate";

    if (!call.user->isSuperAdmin()) {
        if (!call.user->encryptionKeysPerms().canRotate())
            return invalid("vault keys rotate: only super admins or users with rotate encryption keys permission can rotate vault keys");

        log::Registry::audit()->warn(
            "\n[shell::handle_rotate_vault_keys] User {} called to rotate vault keys without super admin privileges\n"
            "WARNING: It is extremely dangerous to assign this permission to non super-admin users, proceed at your own risk.\n",
            call.user->name());
    }

    const auto usage = resolveUsage({"vault", "keys", "rotate"});
    validatePositionals(call, usage);

    const auto syncNow = hasFlag(call, usage->resolveFlag("now")->aliases);
    const auto confirmed = hasFlag(call, "yes");

    // Reports what actually happened per vault: prepare_key_rotation() is a silent no-op while a rotation is
    // already pending, so that case must not be announced as a fresh rotation.
    bool refused = false;   // a mirrored vault's rotation was refused (the single-vault form fails with it)
    const auto rotateKey = [&syncNow, &refused, &confirmed](const std::shared_ptr<storage::Engine>& engine) -> std::string {
        const auto label = "'" + engine->vault->name + "' (ID: " + std::to_string(engine->vault->id) + ")";
        const bool alreadyPending = db::query::vault::Key::keyRotationInProgress(engine->vault->id);
        if (!alreadyPending && ::vh::sync::replicas::replicated(engine->vault->id))
            return "Key rotation for " + label + " is refused: the vault is replicated; " +
                   std::string(::vh::sync::replicas::kRotateHow) + ".\n";
        // A mirrored vault rotates on its core, which delivers the new key version to the mirror first
        // (mirror/rotate/Rotate.hpp): prepare_key_rotation refuses with the reason when it can't (below).
        // A new key version must not seal content before its recovery envelopes reach the bucket a remote attach is
        // filling: the rotation waits for the attach (vault/RemoteAttach.hpp) and starts when it ends.
        // A vault whose remote is read-only or unavailable can't put the new version's envelopes or re-sealed objects
        // in its bucket (storage/RemoteAccess.hpp): the rotation waits until access is full again. Of several, one that
        // takes them is enough to start; the others follow.
        const auto cloud = std::dynamic_pointer_cast<::vh::storage::CloudEngine>(engine);
        auto access = ::vh::storage::remote_access::Mode::Full;
        if (cloud && std::ranges::none_of(cloud->remotes(), [](const auto& r) { return r->syncs() && r->allowsWrites(); })) {
            if (cloud->remotes().size() > 1 && !alreadyPending)
                return "Key rotation for " + label + " waits: none of the vault's remotes takes uploads now (vh vault remote "
                       "list " + std::to_string(engine->vault->id) + ").\n";
            access = cloud->remotes().front()->access().mode;
        }
        if (!alreadyPending && access != ::vh::storage::remote_access::Mode::Full)
            return "Key rotation for " + label + " waits: the vault's remote storage is " +
                   std::string(access == ::vh::storage::remote_access::Mode::ReadOnly ? "read-only" : "unavailable") +
                   " (vh vault remote status " + std::to_string(engine->vault->id) + "); rotate once it is full again.\n";
        if (!alreadyPending && ::vh::vault::remote::queueRotation(engine->vault->id))
            return "Key rotation for " + label + " is queued: a remote is being attached to this vault, and the "
                   "rotation starts once the attach has finished (vh vault remote status " +
                   std::to_string(engine->vault->id) + "). If the bucket then holds archived objects it doesn't start by "
                   "itself: run this command again to see what replacing them costs.\n";
        std::string estimate;
        if (!alreadyPending && cloud)
            if (const auto e = ::vh::vault::remotes::estimateRotation(*cloud); e.needs_confirmation) {
                estimate = rotation_estimate_text(e);
                if (!confirmed)
                    return "Rotating the key of " + label + ":\n" + estimate + "Nothing was changed. Add --yes to start.\n";
            }
        if (!alreadyPending) {
            try {
                engine->encryptionManager->prepare_key_rotation();
            } catch (const ::vh::ops::Refused& e) {
                refused = true;
                return "Key rotation for " + label + " is refused (" + e.code + "): " + e.what() + ".\n";
            }
        }

        std::string line = alreadyPending
            ? "Key rotation for " + label + " is already pending; no new rotation was started."
            : "Key rotation started for " + label + ".";

        if (syncNow) {
            using RunNowResult = ::vh::sync::Controller::RunNowResult;
            switch (runtime::Deps::get().syncController->runNow(engine->vault->id)) {
                case RunNowResult::Started: line += " Sync triggered to re-encrypt data now."; break;
                case RunNowResult::Rerun: line += " Sync already running; an immediate rerun was queued."; break;
                case RunNowResult::NoTask:
                default: line += " WARNING: no sync task is loaded for this vault, so re-encryption did not start."; break;
            }
        } else {
            line += " Existing data is re-encrypted by the next scheduled sync (use --now to sync immediately).";
        }
        return line + "\n" + estimate;
    };

    const auto vaultArg = call.positionals[0];

    if (vaultArg == "all") {
        std::string out;
        for (const auto& engine : runtime::Deps::get().storageManager->getEngines())
            out += rotateKey(engine);
        if (out.empty()) return invalid("vault keys rotate: no vaults found");
        return ok(out);
    }

    const auto engLkp = resolveEngine(call, vaultArg, usage, ERR);
    if (!engLkp || !engLkp.ptr) return invalid(engLkp.error);
    const auto engine = engLkp.ptr;
    if (!db::query::vault::Key::keyRotationInProgress(engine->vault->id) &&
        ::vh::sync::replicas::replicated(engine->vault->id))
        return invalid("vault keys rotate: vault " + std::to_string(engine->vault->id) +
                       " is replicated, and only a solo vault rotates: " + std::string(::vh::sync::replicas::kRotateHow) +
                       " [vault_replicated]");

    auto text = rotateKey(engine);
    if (refused) return invalid("vault keys rotate: " + text);
    return ok(text);
}

namespace recipients_ops = vh::ops::recovery_recipients;

static std::string recipient_text(const recipients_ops::Recipient& r) {
    std::string versions;
    for (const auto v : r.envelope_versions) versions += (versions.empty() ? "" : ", ") + std::to_string(v);
    return fmt::format("  {}{} {}\n    recipient {}  public key {}\n    added {} by {}{}\n    envelopes for key "
                       "version(s): {}\n",
                       r.grant_id, r.label ? " (" + *r.label + ")" : std::string{}, r.revoked_at ? "[revoked]" : "",
                       r.recipient_id, r.public_key, db::encoding::timestampToString(r.added_at), r.authorized_by,
                       r.revoked_at ? "; revoked " + db::encoding::timestampToString(*r.revoked_at) : std::string{},
                       versions.empty() ? "none yet" : versions);
}

static std::string recovery_text(const keys_ops::RecoveryMaterial& m) {
    std::string out = "recovery: " + m.state + "\n";
    if (m.detail) out += "  " + *m.detail + "\n";
    return out;
}

static CommandResult handle_recipient_list(const CommandCall& call) {
    constexpr const auto* ERR = "vault keys recipient list";
    const auto usage = resolveUsage({"vault", "keys", "recipient", "list"});
    validatePositionals(call, usage);
    const auto lookup = resolveVault(call, call.positionals[0], usage, ERR);
    if (!lookup || !lookup.ptr) return invalid(lookup.error);
    try {
        const auto l = recipients_ops::list(call.user, lookup.ptr->id);
        if (hasFlag(call, usage->resolveFlag("json_output")->aliases)) return ok(recipients_ops::toJson(l).dump(4));
        std::string out = fmt::format("Vault {} ('{}'), uid {}\n", l.vault_id, l.vault_name, l.vault_uid);
        if (l.recipients.empty()) out += "  no recovery recipients\n";
        for (const auto& r : l.recipients) out += recipient_text(r);
        return ok(out + recovery_text(l.recovery));
    } catch (const ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

static CommandResult handle_recipient_add(const CommandCall& call) {
    constexpr const auto* ERR = "vault keys recipient add";
    const auto usage = resolveUsage({"vault", "keys", "recipient", "add"});
    validatePositionals(call, usage);
    const auto lookup = resolveVault(call, call.positionals[0], usage, ERR);
    if (!lookup || !lookup.ptr) return invalid(lookup.error);
    const auto key = optVal(call, usage->resolveOptional("public_key")->option_tokens);
    const bool accountKey = hasFlag(call, usage->resolveFlag("account_key")->aliases);
    if (accountKey && key) return invalid(std::string(ERR) + ": give --public-key or --account-key, not both");
    if (!accountKey && (!key || key->empty()))
        return invalid(std::string(ERR) + ": --public-key (or --account-key) is required");
    const auto label = optVal(call, usage->resolveOptional("label")->option_tokens);
    try {
        const auto r = recipients_ops::add(call.user, {.vault_id = lookup.ptr->id, .public_key = key.value_or(""),
                                                       .label = label, .account_key = accountKey},
                                           cli_channel());
        if (hasFlag(call, usage->resolveFlag("json_output")->aliases)) return ok(recipients_ops::toJson(r).dump(4));
        const bool local = lookup.ptr->type == ::vh::vault::model::VaultType::Local;
        std::string out = fmt::format("Enrolled recovery recipient on vault {}; {} envelope(s) written to the vault's "
                                      "{}.\n", lookup.ptr->id, r.envelopes_written, local ? "database" : "bucket");
        out += recipient_text(r.recipient);
        if (r.note) out += "  " + *r.note + "\n";
        return ok(out + recovery_text(r.recovery));
    } catch (const ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

static CommandResult handle_recipient_revoke(const CommandCall& call) {
    constexpr const auto* ERR = "vault keys recipient revoke";
    const auto usage = resolveUsage({"vault", "keys", "recipient", "revoke"});
    validatePositionals(call, usage);
    const auto lookup = resolveVault(call, call.positionals[0], usage, ERR);
    if (!lookup || !lookup.ptr) return invalid(lookup.error);
    try {
        const auto r = recipients_ops::revoke(call.user, lookup.ptr->id, call.positionals[1], cli_channel());
        if (hasFlag(call, usage->resolveFlag("json_output")->aliases)) return ok(recipients_ops::toJson(r).dump(4));
        std::string out = "Revoked recovery recipient " + r.recipient.grant_id + ": no new envelopes are written for it.\n";
        if (r.recovery.rotation_needed)
            out += "It still holds envelopes of key versions the vault uses: rotate the key (vh vault keys rotate " +
                   std::to_string(lookup.ptr->id) + ") to cut it off from new data.\n";
        return ok(out + recovery_text(r.recovery));
    } catch (const ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

static CommandResult handle_vault_keys_recipient(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    const auto [subcommand, subcall] = descend(call);
    if (isCommandMatch({"vault", "keys", "recipient", "list"}, subcommand)) return handle_recipient_list(subcall);
    if (isCommandMatch({"vault", "keys", "recipient", "add"}, subcommand)) return handle_recipient_add(subcall);
    if (isCommandMatch({"vault", "keys", "recipient", "revoke"}, subcommand)) return handle_recipient_revoke(subcall);
    return invalid("vault keys recipient: unknown subcommand '" + std::string(subcommand) + "'. Use: list | add | revoke");
}

static bool isVaultKeysMatch(const std::string& cmd, const std::string_view input) {
    return isCommandMatch({"vault", "keys", cmd}, input);
}

CommandResult commands::vault::handle_vault_keys(const CommandCall& call) {
    if (call.positionals.empty()) return usage(call.constructFullArgs());
    const auto [subcommand, subcall] = descend(call);

    if (isVaultKeysMatch("export", subcommand)) return handle_export_vault_keys(subcall);
    if (isVaultKeysMatch("rotate", subcommand)) return handle_rotate_vault_keys(subcall);
    if (isVaultKeysMatch("inspect", subcommand)) return handle_inspect_vault_key(subcall);
    if (isVaultKeysMatch("status", subcommand)) return handle_vault_keys_status(subcall);
    if (isVaultKeysMatch("import", subcommand)) return handle_vault_keys_import(subcall);
    if (isVaultKeysMatch("recipient", subcommand)) return handle_vault_keys_recipient(subcall);

    return invalid("vault keys: unknown subcommand '" + std::string(subcommand) +
                   "'. Use: status | export | import | rotate | inspect | recipient");
}
