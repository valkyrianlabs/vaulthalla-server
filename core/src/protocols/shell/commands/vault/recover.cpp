// `vh vault recover` (#371, design/encryption/03-metadata-recovery.md §6): ops::vault_recover over the CLI. The kit
// and the export are read by vh on the caller's side and arrive as one bundle (shell/ClientInput.hpp); the daemon
// never opens a path the caller names. With --from-cloud the keys come from the linked Vaulthalla Cloud account
// instead (ops::cloud_restore), as an export the same restore proves; --from-cloud without --api-key restores a vault
// kept in managed storage, reading its bucket with a key of this server's own (ops::cloud_storage::keyForRestore).
// With --from-copy <link> or --from-dump <archive> the vault comes back from its opaque copy as a local vault (#554
// slice F, ops::vault_recover Request::opaque); the dump arrives as a put transfer beside the attached material. With
// --from-held <copy> a kept copy this server holds is claimed in place (#554, Request::Opaque::held); with
// --from-orphan <server>:<copy> an orphaned copy a linked server holds is claimed over the link (#554,
// Request::Opaque::orphan: claim tokens from the export, mirror/opaque/Orphans.hpp).

#include "json/Bounded.hpp"
#include "protocols/shell/commands/vault.hpp"
#include "protocols/shell/ClientInput.hpp"
#include "protocols/shell/SocketIO.hpp"
#include "protocols/shell/types.hpp"
#include "protocols/shell/util/argsHelpers.hpp"
#include "protocols/shell/commands/helpers.hpp"
#include "CommandUsage.hpp"
#include "ops/Error.hpp"
#include "ops/CloudRestore.hpp"
#include "ops/CloudStorage.hpp"
#include "ops/VaultRecover.hpp"
#include "ops/VaultReplicas.hpp"
#include "protocols/shell/Transfer.hpp"
#include "mirror/opaque/Recover.hpp"
#include "rbac/identities/User.hpp"
#include "units/Size.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <cctype>
#include <chrono>
#include <cstdint>
#include <string>
#include <thread>
#include <variant>

namespace vh::protocols::shell::commands::vault {

namespace recover_cli {

namespace recover_ops = vh::ops::vault_recover;
namespace keys_ops = vh::ops::vault_keys;

// Best effort: the parsed documents' secrets (seed, key strings) are zeroed once the restore is done with them.
void wipe(nlohmann::json& j) {
    if (j.is_array()) {
        for (auto& e : j) wipe(e);
    } else if (j.is_object()) {
        for (auto it = j.begin(); it != j.end(); ++it) {
            if ((it.key() == "key" || it.key() == "recovery_seed") && it->is_string()) {
                auto& text = it->get_ref<std::string&>();
                std::fill(text.begin(), text.end(), '\0');
            } else {
                wipe(*it);
            }
        }
    }
}

std::string text(const recover_ops::Result& r) {
    const auto& j = r.report;
    std::string out;
    if (r.dry_run)
        out += fmt::format("Dry run: vault {} in the {} (nothing was written)\n", j.value("vault_uid", ""),
                           j.contains("opaque") ? "opaque copy" : "bucket");
    else if (j.contains("join"))
        out += fmt::format("Vault {} ('{}') joined: this server is one more writer of it ({} before){}\n",
                           r.vault_id.value_or(0), r.vault_name, j["join"]["writers"].size(),
                           r.key_available ? "" : " [not started]");
    else
        out += fmt::format("Vault {} ('{}') restored from {} ({}){}\n", r.vault_id.value_or(0), r.vault_name,
                           j.contains("opaque") ? "its opaque copy" : "the bucket", r.mode,
                           r.key_available ? "" : " [not started]");
    const auto& c = j["counts"];
    out += fmt::format("  manifest: {}{}; {}\n", j.value("blind", false) ? "none usable (blind rebuild)" : "epoch " +
                                                 (j["epoch"].is_null() ? std::string("?") : j["epoch"].dump()),
                       j["published_at"].is_null() ? "" : ", published " + j["published_at"].get<std::string>(),
                       j.value("freshness_report", ""));
    out += fmt::format("  {} file(s), {} folder(s), {} symlink(s), {} in the trash, {} provider version(s), {} snapshot(s) "
                       "({} of {} member(s) restorable from the bucket)\n",
                       c.value("files", 0), c.value("folders", 0), c.value("symlinks", 0), c.value("trashed", 0),
                       c.value("provider_versions", 0), c.value("snapshots", 0), c.value("snapshot_members_restorable", 0),
                       c.value("snapshot_members", 0));
    for (const auto& v : j["key_versions"])
        out += fmt::format("  key version {}: {} ({}{})\n", v.value("version", 0), v.value("state", ""),
                           v.value("verdict", ""), v.contains("detail") ? ": " + v["detail"].get<std::string>() : "");
    if (!j["orphans"].empty()) out += fmt::format("  {} orphan object(s) placed under /Recovered\n", j["orphans"].size());
    if (!j["missing_objects"].empty() && !j.contains("opaque"))
        out += fmt::format("  {} file(s) whose object is missing from the bucket (restored as unavailable)\n",
                           j["missing_objects"].size());
    if (!j["rejected_objects"].empty())
        out += fmt::format("  {} object(s) that did not authenticate (left untouched)\n", j["rejected_objects"].size());
    for (const auto& i : j["issues"]) out += "  issue: " + i.get<std::string>() + "\n";
    const auto& d = j["downloads"];
    out += fmt::format("  downloaded: {} manifest, {} envelope, {} header byte(s); {} content byte(s)\n",
                       d.value("manifest_bytes", 0), d.value("envelope_bytes", 0), d.value("header_bytes", 0),
                       d.value("content_bytes", 0));
    if (r.published_epoch) out += fmt::format("  published manifest epoch {}\n", *r.published_epoch);
    if (const auto& s = r.salvage)
        out += fmt::format("  salvage: {} file(s) re-encrypted under key version {}, {} unrecoverable, {} skipped "
                           "(remote), {} deferred, {} failed\n", s->salvaged, s->new_version.value_or(0),
                           s->unrecoverable, s->skipped_remote, s->deferred, s->failed);
    if (j.contains("opaque")) {
        const auto& o = j["opaque"];
        const auto source = o.value("source", "");
        if (source == "held")
            out += fmt::format("  source: the opaque copy held here (opaque vault {}), manifest generation {} (the copy "
                               "retains {} to {})\n",
                               o.value("opaque_vault", 0), o.value("generation", 0), o.value("oldest_retained", 0),
                               o.value("head", 0));
        else if (source == "orphan" && o["orphan"].is_object())
            out += fmt::format("  source: orphaned opaque copy {} on linked server {} ({}), claimed over the link, "
                               "manifest generation {} (the copy retains {} to {}){}\n",
                               o["orphan"].value("copy", 0), o["orphan"].value("peer_id", 0),
                               o["orphan"].value("peer", ""), o.value("generation", 0), o.value("oldest_retained", 0),
                               o.value("head", 0),
                               o.contains("kept") ? "" : "; the copy stays there as it was");
        else
            out += fmt::format("  source: {} of the opaque copy{}, manifest generation {} (the copy retains {} to {})\n",
                               source == "dump" ? "a dump" : "the link",
                               o["link"].is_string() ? " " + o["link"].get<std::string>() : "",
                               o.value("generation", 0), o.value("oldest_retained", 0), o.value("head", 0));
        if (o["missing"].value("count", 0) > 0)
            out += fmt::format("  {} file(s) whose content the copy does not hold (nothing was restored)\n",
                               o["missing"].value("count", 0));
        if (j.contains("restored"))
            out += fmt::format("  restored on this server: {} file(s) ({} empty), {} folder(s), {} byte(s)\n",
                               j["restored"].value("files", 0), j["restored"].value("empty_files", 0),
                               j["restored"].value("folders", 0), j["restored"].value("plaintext_bytes", 0));
        out += "  version history is not included in an opaque copy\n";
        if (o.contains("kept") && o["kept"].is_object()) {
            const auto& k = o["kept"];
            const auto state = k.value("state", "");
            if (state == "linked")
                out += fmt::format("  kept: the copy on linked server {} is this vault's opaque copy now (link {}); the "
                                   "next delivery sends only what changed\n",
                                   o["orphan"].value("peer_id", 0), k.value("link", 0));
            else if (state == "pending")
                out += "  kept: not settled yet (" + k.value("detail", std::string("no answer")) +
                       "); this server settles it with the holder once their link is up (vh mirror opaque list)\n";
            else
                out += "  not kept: " + k.value("detail", std::string("the holder did not take it")) +
                       "; the vault is restored here, and the copy stays there as an orphan\n";
        }
        if (o.contains("claimed"))
            out += fmt::format("  claimed: opaque vault {} ({} object(s), {} manifest generation(s), {} byte(s)) is no "
                               "longer held as an opaque copy\n",
                               o.value("opaque_vault", 0), o["claimed"].value("objects", 0),
                               o["claimed"].value("generations", 0), o["claimed"].value("bytes", 0));
        if (o.contains("key_holder")) {
            auto sentence = o["key_holder"].get<std::string>();
            if (!sentence.empty()) sentence[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(sentence[0])));
            out += "  " + sentence + ".\n";
        }
    }
    if (r.note) out += "  " + *r.note + "\n";
    return out;
}

// `--from-cloud`: asks the linked Vaulthalla Cloud account for the vault's keys and waits, printing the restore code,
// until a device delivers them (ops::cloud_restore). Returns the export they make (and sets `checkpoint` to the cloud's
// record, the restore's rollback bound), or the result to stop with.
std::variant<nlohmann::json, CommandResult> keysFromCloud(const CommandCall& call, const std::string& vaultUid,
                                                          const keys_ops::Channel channel, std::string& restoreId,
                                                          std::optional<vl::keykit::KitCheckpoint>& checkpoint,
                                                          const bool join) {
    namespace restore = vh::ops::cloud_restore;
    const auto* ERR = join ? "vault join" : "vault recover";
    if (!call.io)
        return invalid(std::string(ERR) + ": --from-cloud waits for your devices, so it runs in a terminal");
    restore::Started started;
    try {
        started = restore::start(call.user, vaultUid, channel, join ? restore::Intent::Join : restore::Intent::Restore);
    } catch (const ops::Refused& e) {
        return invalid(std::string(ERR) + ": " + e.what() + " [" + e.code + "]");
    } catch (const ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
    restoreId = started.restore_id;
    call.io->print(fmt::format(
        "Restore code   {}\n"
        "  1. Approve the {} on vaulthalla.cloud.\n"
        "  2. On a device that holds a recovery recipient of this vault (Vaulthalla Desktop), deliver the keys; it must "
        "show the same code. If it doesn't, don't deliver.\n"
        "Waiting... (Ctrl-C cancels the restore)\n",
        started.restore_code, join ? "join (it adds this server to the vault)" : "restore"));
    for (;;) {
        if (!call.io->peerConnected()) return invalid(std::string(ERR) + ": stopped; the restore was cancelled");
        try {
            if (auto delivered = restore::poll(call.user, restoreId)) {
                call.io->print(fmt::format("{} delivered {} key version(s); restoring...\n", delivered->deliverer,
                                           delivered->versions));
                checkpoint = delivered->checkpoint;
                return std::move(delivered->exported);
            }
        } catch (const ops::Refused& e) {
            return invalid(std::string(ERR) + ": " + e.what() + " [" + e.code + "]");
        } catch (const ops::Error& e) {
            return invalid(std::string(ERR) + ": " + e.what());
        }
        std::this_thread::sleep_for(std::chrono::seconds(3));
    }
}

// `--from-dump`: the archive arrives as a put transfer (protocols/shell/Transfer.hpp), every piece fed to the dump
// reader as it comes (each member straight into staging: never the whole archive in memory). The source, or the
// result to stop with.
std::variant<std::shared_ptr<vh::mirror::opaque::recover::Source>, CommandResult> receiveDump(const CommandCall& call) {
    namespace oc = vh::mirror::opaque::recover;
    namespace tx = vh::protocols::shell::transfer;
    const auto* ERR = "vault recover";
    if (!call.transfer || !call.transfer->putSize)
        return invalid(std::string(ERR) + ": --from-dump: the archive did not come with the request (is vh older than "
                                          "the daemon?)");
    const auto size = *call.transfer->putSize;
    const int fd = call.transfer->fd;
    try {
        auto staging = oc::Staging::create();
        if (staging->available() < size + size / 20 + (64ull << 20))
            return invalid(fmt::format("{}: the archive ({}) does not fit this server's free space beside its "
                                       "vaults; nothing was written [{}]",
                                       ERR, units::sizeText(size), oc::kNoSpace));
        oc::DumpReader reader(std::move(staging));
        if (!SocketIO::send_json(fd, {{"type", "transfer-ready"}, {"size", size}}))
            return CommandResult{tx::exitcode::kTempFail, "", std::string(ERR) + ": the client went away\n"};
        std::uint64_t received = 0, seq = 0;
        for (;;) {
            const auto frame = SocketIO::recv_json(fd, tx::kMaxTransferFrameBytes);
            const auto type = frame.value("type", std::string{});
            if (type == "data") {
                if (!frame.contains("seq") || !frame["seq"].is_number_unsigned() ||
                    frame["seq"].get<std::uint64_t>() != seq)
                    return CommandResult{tx::exitcode::kDataErr, "", std::string(ERR) + ": a data frame arrived out of "
                                                                                        "order\n"};
                const auto bytes = frame.contains("b64") && frame["b64"].is_string()
                                       ? tx::decodeChunk(frame["b64"].get_ref<const std::string&>())
                                       : std::nullopt;
                if (!bytes || bytes->empty() || bytes->size() > size - received)
                    return CommandResult{tx::exitcode::kDataErr, "", std::string(ERR) + ": a data frame is malformed\n"};
                reader.write(*bytes);
                received += bytes->size();
                ++seq;
            } else if (type == "transfer-end") {
                if (!frame.contains("bytes") || !frame["bytes"].is_number_unsigned() ||
                    frame["bytes"].get<std::uint64_t>() != size || received != size)
                    return CommandResult{tx::exitcode::kDataErr, "",
                                         fmt::format("{}: the archive ended with {} of {} bytes; nothing was written\n",
                                                     ERR, received, size)};
                break;
            } else if (type == "transfer-abort") {
                return invalid(std::string(ERR) + ": cancelled by the client; nothing was written");
            } else {
                return CommandResult{tx::exitcode::kDataErr, "", std::string(ERR) + ": unexpected frame during the "
                                                                                    "transfer\n"};
            }
        }
        return std::shared_ptr<oc::Source>(reader.finish());
    } catch (const ops::Refused& e) {
        return invalid(std::string(ERR) + ": " + e.what() + " [" + e.code + "]");
    } catch (const ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

}  // namespace recover_cli

// `vh vault recover`, and `vh vault join` (the same restore in join mode, ops::vault_replicas::join).
static CommandResult recoverOrJoin(const CommandCall& call, const bool join) {
    using namespace recover_cli;
    const auto* ERR = join ? "vault join" : "vault recover";
    const auto usage = resolveUsage({"vault", join ? "join" : "recover"});
    validatePositionals(call, usage);
    const bool fromCloud = hasFlag(call, "from-cloud");
    if (fromCloud && call.input) return invalid(std::string(ERR) + ": --from-cloud replaces --kit and --export");
    if (!fromCloud && !call.input)
        return invalid(std::string(ERR) + ": no recovery material came with the request. vh reads --kit and --export on "
                       "your side and sends their contents; the daemon never opens them (is vh older than the daemon?)");
    nlohmann::json bundle, kit, exported;
    try {
        if (!fromCloud) bundle = vh::bounded_json::parse(*call.input);
    } catch (const std::exception&) {
        return invalid(std::string(ERR) + ": the attached material is not what vh sends (is vh older than the daemon?)");
    }
    struct Wipe {
        nlohmann::json& a;
        nlohmann::json& b;
        nlohmann::json& c;
        ~Wipe() {
            recover_cli::wipe(a);
            recover_cli::wipe(b);
            for (auto& [_, v] : c.items())
                if (v.is_string()) {
                    auto& t = v.get_ref<std::string&>();
                    std::fill(t.begin(), t.end(), '\0');
                }
        }
    } wipeAll{kit, exported, bundle};
    if (!fromCloud &&
        (!bundle.is_object() || bundle.value("type", "") != vh::protocols::shell::client_input::kBundleType))
        return invalid(std::string(ERR) + ": the attached material is not what vh sends (is vh older than the daemon?)");
    try {
        if (bundle.contains("kit")) kit = vh::bounded_json::parse(bundle["kit"].get<std::string>());
    } catch (const std::exception&) {
        return invalid(std::string(ERR) + ": the --kit file is not a JSON recovery kit");
    }
    try {
        if (bundle.contains("export")) exported = vh::bounded_json::parse(bundle["export"].get<std::string>());
    } catch (const std::exception&) {
        return invalid(std::string(ERR) + ": the --export file is not a JSON key export. Decrypt a GPG export first");
    }

    recover_ops::Request req;
    const auto fromCopy = optVal(call, "from-copy");
    const bool fromDump = hasFlag(call, "from-dump") || optVal(call, "from-dump").has_value();
    const auto fromHeld = optVal(call, "from-held");
    const auto fromOrphan = optVal(call, "from-orphan");
    if (fromCopy || fromDump || fromHeld || fromOrphan) {
        if (join) return invalid(std::string(ERR) + ": an opaque copy is restored, never joined");
        if (fromCloud) return invalid(std::string(ERR) + ": --from-cloud reads a bucket; a copy takes --kit/--export");
        if ((fromCopy ? 1 : 0) + (fromDump ? 1 : 0) + (fromHeld ? 1 : 0) + (fromOrphan ? 1 : 0) > 1)
            return invalid(std::string(ERR) + ": --from-copy, --from-dump, --from-held and --from-orphan can't be "
                                              "combined");
        req.opaque.emplace();
        if (fromCopy) req.opaque->link = *fromCopy;
        if (hasFlag(call, "keep-copy")) {
            if (!fromOrphan)
                return invalid(std::string(ERR) + ": --keep-copy keeps an orphaned copy claimed over the link "
                                                  "(--from-orphan)");
            req.opaque->keep_copy = true;
        }
        if (fromOrphan) {
            // <server>:<copy>, split at the last colon (a server's name may hold one; the copy is a number).
            const auto colon = fromOrphan->rfind(':');
            uint64_t n = 0;
            bool okNumber = colon != std::string::npos && colon > 0 && colon + 1 < fromOrphan->size();
            if (okNumber) {
                try {
                    std::size_t used = 0;
                    const auto digits = fromOrphan->substr(colon + 1);
                    n = std::stoull(digits, &used);
                    okNumber = used == digits.size() && n > 0 && n <= UINT32_MAX;
                } catch (const std::exception&) {
                    okNumber = false;
                }
            }
            if (!okNumber)
                return invalid(std::string(ERR) + ": --from-orphan is <server>:<copy>, the copy's number as vh mirror "
                                                  "opaque orphans <server> lists it");
            req.opaque->orphan = recover_ops::Request::Opaque::Orphan{.peer = fromOrphan->substr(0, colon),
                                                                      .copy = static_cast<uint32_t>(n)};
        }
        if (fromHeld) {
            try {
                std::size_t used = 0;
                const auto n = std::stoull(*fromHeld, &used);
                if (used != fromHeld->size() || n == 0 || n > UINT32_MAX) throw std::invalid_argument("not an id");
                req.opaque->held = static_cast<uint32_t>(n);
            } catch (const std::exception&) {
                return invalid(std::string(ERR) + ": --from-held is the opaque vault's number here (vh vault opaque "
                                                  "list)");
            }
        }
        if (const auto g = optVal(call, "generation")) {
            try {
                std::size_t used = 0;
                const auto n = std::stoull(*g, &used);
                if (used != g->size() || n == 0) throw std::invalid_argument("not positive");
                req.opaque->generation = n;
            } catch (const std::exception&) {
                return invalid(std::string(ERR) + ": --generation is a manifest generation number (1 or more)");
            }
        }
    } else if (hasFlag(call, "keep-copy")) {
        return invalid(std::string(ERR) + ": --keep-copy keeps an orphaned copy claimed over the link (--from-orphan)");
    } else if (optVal(call, "generation")) {
        return invalid(std::string(ERR) + ": --generation chooses a generation of an opaque copy (--from-copy, "
                                          "--from-dump, --from-held, --from-orphan)");
    }
    try {
        const auto keyId = apiKeyIdFromOption(call);
        // A cloud restore or join of a managed vault gets this server's own bucket key from the cloud.
        if (!keyId && !fromCloud && !req.opaque) return invalid(std::string(ERR) + ": --api-key is required");
        if (keyId) req.api_key_id = *keyId;
        req.bucket = optVal(call, "bucket").value_or("");
        if (keyId && req.opaque)
            return invalid(std::string(ERR) + ": --api-key and --bucket name a bucket; a copy is read from its link, "
                                              "its dump or this server's store");
        if (keyId && req.bucket.empty()) return invalid(std::string(ERR) + ": --bucket is required with --api-key");
        if (!keyId && !req.bucket.empty() && !req.opaque)
            return invalid(std::string(ERR) + ": --bucket names a bucket of your own storage, with its --api-key");
        req.kit = kit.is_null() ? nullptr : &kit;
        req.exported = exported.is_null() ? nullptr : &exported;
        req.into = optVal(call, std::vector<std::string>{"into", "name"});
        req.vault_uid = optVal(call, "vault-uid");
        if (optVal(call, "owner")) req.owner_id = resolveOwner(call, usage)->id;
        req.accept_rollback = hasFlag(call, "accept-rollback");
        req.dry_run = hasFlag(call, "dry-run");
        req.salvage = hasFlag(call, "salvage");
        req.confirm_name = optVal(call, "confirm-name");
    } catch (const ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
    const bool json = hasFlag(call, usage->resolveFlag("json_output")->aliases);
    const auto channel = AgentCallScope::active() ? keys_ops::Channel::Agent : keys_ops::Channel::Cli;
    // --from-copy / --from-dump (#554 slice F) / --from-held (#554): the vault comes back from its opaque copy as a
    // local vault here.
    if (req.opaque) {
        try {
            recover_ops::authorizeOpaque(call.user, req, channel);
        } catch (const ops::Refused& e) {
            if (json) return invalid(nlohmann::json{{"error", e.code}, {"message", e.what()}}.dump(4));
            return invalid(std::string(ERR) + ": " + e.what() + " [" + e.code + "]");
        } catch (const ops::Error& e) {
            return invalid(std::string(ERR) + ": " + e.what());
        }
        if (!req.opaque->link && !req.opaque->held && !req.opaque->orphan) {
            auto received = receiveDump(call);
            if (auto* stop = std::get_if<CommandResult>(&received)) return std::move(*stop);
            req.opaque->source = std::move(std::get<std::shared_ptr<vh::mirror::opaque::recover::Source>>(received));
        }
    }
    // A join is refused here, before a restore request reaches the cloud (whose approval would add the replica) or a
    // bucket key is made: the flag off, an agent, a browser session, not a super admin.
    if (join) {
        try {
            vh::ops::vault_replicas::requireJoinAllowed(call.user, channel);
        } catch (const ops::Refused& e) {
            if (json) return invalid(nlohmann::json{{"error", e.code}, {"message", e.what()}}.dump(4));
            return invalid(std::string(ERR) + ": " + e.what() + " [" + e.code + "]");
        } catch (const ops::Error& e) {
            return invalid(std::string(ERR) + ": " + e.what());
        }
    }

    // --from-cloud: the keys come from the linked account through a device; the restore completes only once they
    // were imported (or a dry run reported), and is cancelled on every other way out.
    struct CloudRestore {
        const CommandCall& call;
        std::string id;
        bool done = false;
        std::string joinUid{};   // a join: once approved, cancelling doesn't remove the replica; leaving does
        ~CloudRestore() {
            if (id.empty() || done) return;
            vh::ops::cloud_restore::cancel(call.user, id);
            if (!joinUid.empty()) {
                std::string error;
                (void)vh::ops::cloud_storage::reportLeft(joinUid, error);   // 404 when the join wasn't approved
            }
        }
    } cloudRestore{call, {}, false};
    if (fromCloud) {
        if (!req.vault_uid) return invalid(std::string(ERR) + ": --from-cloud needs --vault-uid (`vh cloud recovery status` "
                                           "on the original server, or vaulthalla.cloud, shows it)");
        if (join) cloudRestore.joinUid = *req.vault_uid;
        auto keys = keysFromCloud(call, *req.vault_uid, channel, cloudRestore.id, req.checkpoint, join);
        if (auto* stop = std::get_if<CommandResult>(&keys)) return std::move(*stop);
        exported = std::move(std::get<nlohmann::json>(keys));
        req.exported = &exported;
    }
    // The managed bucket's key for this server (the join is approved by now: it is a replica at the cloud).
    std::optional<vh::ops::cloud_storage::JoinedBucket> managedKey;
    if (join && fromCloud && req.api_key_id == 0) {
        try {
            managedKey = vh::ops::cloud_storage::joinBucketKey(call.user, *req.vault_uid);
        } catch (const ops::Refused& e) {
            return invalid(std::string(ERR) + ": " + e.what() + " [" + e.code + "]");
        } catch (const ops::Error& e) {
            return invalid(std::string(ERR) + ": " + e.what());
        }
        if (!managedKey)
            return invalid(std::string(ERR) + ": the vault's bucket isn't managed storage: give this server's own key for "
                                              "it (--api-key, --bucket)");
        req.api_key_id = managedKey->api_key_id;
        req.bucket = managedKey->bucket;
    }
    // A managed vault: the approval moved it to this server's deployment, so its bucket key is this server's to ask for
    // now (the sealed exchange); it is kept only if the restore writes the vault.
    struct ManagedKey {
        std::optional<vh::ops::cloud_storage::RestoreKey> key;
        bool adopted = false;
        ~ManagedKey() {
            if (key && !adopted) vh::ops::cloud_storage::discardRestoreKey(*key);
        }
    } managed;
    if (!join && fromCloud && req.api_key_id == 0) {
        try {
            const auto owner = req.owner_id.value_or(call.user->id);
            managed.key = vh::ops::cloud_storage::keyForRestore(call.user, *req.vault_uid, owner, channel);
        } catch (const ops::Refused& e) {
            return invalid(std::string(ERR) + ": the managed bucket's key: " + e.what() + " [" + e.code + "]");
        } catch (const ops::Error& e) {
            return invalid(std::string(ERR) + ": the managed bucket's key: " + e.what());
        }
        req.api_key_id = managed.key->api_key_id;
        req.bucket = managed.key->bucket;
    }

    try {
        recover_ops::Result result;
        try {
            result = join ? vh::ops::vault_replicas::join(call.user, req, channel)
                          : recover_ops::recover(call.user, req, channel);
        } catch (const ops::NeedsConfirmation& e) {
            if (req.confirm_name)
                return invalid(std::string(ERR) + ": --confirm-name is not the restored vault's name; nothing was written");
            if (!call.io) {
                noteConfirmationNeeded(e.code, {"--confirm-name"});
                return invalid(std::string(ERR) + ": " + e.what() +
                               "\nRe-run in a terminal, or pass --confirm-name <vault name>.");
            }
            req.confirm_name = call.io->prompt(std::string(e.what()) + "\nVault name: ", "");
            try {
                result = recover_ops::recover(call.user, req, channel);
            } catch (const ops::NeedsConfirmation&) {
                return invalid(std::string(ERR) + ": that is not the vault's name; nothing was written");
            }
        }
        if (managed.key && result.written && result.vault_id) {
            vh::ops::cloud_storage::adoptRestored(*managed.key, *result.vault_id);
            managed.adopted = true;
        }
        if (fromCloud) {
            vh::ops::cloud_restore::complete(call.user, cloudRestore.id);
            cloudRestore.done = true;
        }
        // The managed-storage pass's cached overview predates this vault: the next pass fetches a fresh one first.
        if ((fromCloud || join) && result.written) vh::ops::cloud_storage::refreshSoon();
        if (managedKey && result.written && result.vault_id)
            vh::ops::cloud_storage::adoptJoinedVault(*result.vault_id, *req.vault_uid, *managedKey);
        if (json) return ok(recover_ops::toJson(result).dump(4));
        return ok(text(result));
    } catch (const ops::Refused& e) {
        if (json) return invalid(nlohmann::json{{"error", e.code}, {"message", e.what()}}.dump(4));
        return invalid(std::string(ERR) + ": " + e.what() + " [" + e.code + "]");
    } catch (const ops::Error& e) {
        return invalid(std::string(ERR) + ": " + e.what());
    }
}

CommandResult handle_vault_recover(const CommandCall& call) { return recoverOrJoin(call, false); }
CommandResult handle_vault_join(const CommandCall& call) { return recoverOrJoin(call, true); }

}
