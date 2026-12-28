#include "ops/Replace.hpp"

#include "db/query/fs/ContentFacts.hpp"
#include "db/query/identities/User.hpp"
#include "fs/cache/Registry.hpp"
#include "fs/model/File.hpp"
#include "mirror/access/Access.hpp"
#include "ops/Error.hpp"
#include "ops/RecoveryAccess.hpp"
#include "ops/Vaults.hpp"
#include "rbac/identities/User.hpp"
#include "rbac/resolver/vault/all.hpp"
#include "recovery/local/Versions.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/Manager.hpp"
#include "trash/Hold.hpp"
#include "trash/Room.hpp"
#include "vault/EncryptionManager.hpp"
#include "vault/Facts.hpp"
#include "vault/model/Vault.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <filesystem>
#include <memory>
#include <set>

namespace vh::ops::replace {

namespace replace_detail {

using Action = vh::rbac::permission::vault::FilesystemAction;
using Gate = vh::ops::recovery::access::Gate;
using vh::db::query::fs::ContentFacts;
using vh::db::query::fs::Earlier;

constexpr std::size_t kEarlier = 100;   // how many earlier contents of one file are looked at

// "a/report.pdf" → "a/report (2).pdf", the first that is free.
std::string freeName(const std::string& name, const std::set<std::string>& given, const std::function<bool(const std::string&)>& taken) {
    const std::filesystem::path path(name);
    const auto file = path.filename().string();
    const auto ext = file.starts_with('.') && file.find('.', 1) == std::string::npos ? std::string() : path.extension().string();
    const auto stem = file.substr(0, file.size() - ext.size());
    for (unsigned n = 2;; ++n) {
        const auto next = (path.parent_path() / fmt::format("{} ({}){}", stem, n, ext)).generic_string();
        if (!given.contains(next) && !taken(next)) return next;
    }
}

struct Candidate {
    std::string generation;
    unsigned int key_version{};
    std::optional<std::time_t> since{};     // of an earlier one; none: what is there now
};

// Whether the content with this digest was sealed as this generation. False when nothing says so.
bool holds(const vh::storage::Engine& engine, const Candidate& c, const ContentFacts::Known& known, const vh::vault::facts::Digest& digest) {
    if (!known.fingerprint) return false;
    try {
        const auto key = engine.encryptionManager->historicalKeySnapshot(c.key_version);
        return vh::vault::facts::equal(*known.fingerprint, vh::vault::facts::fingerprint(*key, c.generation, digest));
    } catch (const std::exception&) {
        return false;   // its key isn't held any more
    }
}

void compare(Answer& out, const vh::storage::Engine& engine, const vh::fs::model::File& there, const std::string& path,
             const Asked& asked, const std::optional<vh::vault::facts::Digest>& digest) {
    if (asked.size_bytes == 0) {
        if (there.size_bytes == 0) out.same = "now";
        return;
    }
    std::vector<Candidate> candidates;
    if (there.size_bytes == asked.size_bytes && !there.encryption_iv.empty())
        candidates.push_back({there.encryption_iv, there.encrypted_with_key_version, std::nullopt});
    for (const auto& e : Earlier::at(engine.vault->id, path, there.id, kEarlier))
        if (e.size_bytes == asked.size_bytes) candidates.push_back({e.generation, e.key_version, e.since});
    std::vector<std::string> generations;
    for (const auto& c : candidates) generations.push_back(c.generation);
    const auto known = ContentFacts::of(engine.vault->id, generations);
    for (const auto& c : candidates) {
        const auto it = known.find(c.generation);
        if (it == known.end() || !it->second.fingerprint) continue;
        out.comparable = true;
        if (!digest || !holds(engine, c, it->second, *digest)) continue;
        out.same = c.since ? "earlier" : "now";
        out.same_since = c.since;
        return;
    }
}

}

Report check(const Actor& actor, const uint32_t vaultId, const std::string& folder, const std::vector<Asked>& files) {
    namespace d = replace_detail;
    requireActor(actor);
    if (files.empty() || files.size() > kMaxFiles) throw Invalid(fmt::format("name between 1 and {} files", kMaxFiles));
    const auto& deps = vh::runtime::Deps::get();
    const auto engine = deps.storageManager ? deps.storageManager->getEngine(vaultId) : nullptr;
    if (!engine || !engine->vault) throw NotFound("no storage engine for vault " + std::to_string(vaultId));
    d::Gate gate(actor, engine);
    const auto base = vh::ops::recovery::access::normalize(folder.empty() ? "/" : folder);
    if (!gate.allows(base, d::Action::Lookup, true)) throw Denied("Permission denied: " + base);

    const auto pathOf = [&](const std::string& name) {
        return vh::ops::recovery::access::normalize((std::filesystem::path(base) / name).generic_string());
    };
    std::set<std::string> given;            // names that are, or will be, somebody's
    for (const auto& f : files) {
        const std::filesystem::path name(f.name);
        if (f.name.empty() || f.name.ends_with('/') || name.is_absolute() ||
            std::ranges::any_of(name, [](const auto& part) { return part == ".." || part == "."; }))
            throw Invalid("not a name below the folder: " + f.name);
        given.insert(std::filesystem::path(f.name).lexically_normal().generic_string());
    }
    const auto entryAt = [&](const std::string& path) { return deps.fsCache->getEntry(engine->vaultPathToFusePath(path)); };
    const auto readOnly = vh::mirror::access::refusalReason(vaultId);

    using Fate = vh::trash::WhenReplaced::Fate;
    const vh::trash::WhenReplaced replaced(*engine);
    std::set<Fate> fates;                   // of what would be replaced
    Report report;
    report.kept_seconds = replaced.time().count();
    auto& out = report.files;
    for (const auto& asked : files) {
        Answer a{.name = asked.name};
        const auto path = pathOf(asked.name);
        const auto entry = entryAt(path);
        if (!entry) {
            a.there = "nothing";
            out.push_back(std::move(a));
            continue;
        }
        const auto file = std::dynamic_pointer_cast<vh::fs::model::File>(entry);
        const bool visible = gate.allows(path, d::Action::Lookup, entry->isDirectory());
        a.there = !visible ? "other" : file ? "file" : entry->isDirectory() ? "folder" : "other";
        a.free_name = d::freeName(std::filesystem::path(asked.name).lexically_normal().generic_string(), given,
                                  [&](const std::string& name) { return entryAt(pathOf(name)) != nullptr; });
        given.insert(a.free_name);
        if (a.there != "file") {
            a.refusal = a.there == "folder" ? "a folder has this name" : "something that isn't a file has this name";
            out.push_back(std::move(a));
            continue;
        }

        a.content_version = vh::storage::generationOf(*file).etag();
        a.size_bytes = file->size_bytes;
        a.stored_at = file->updated_at;
        if (readOnly) a.refusal = vh::mirror::access::sentence(*readOnly);
        else if (!gate.allows(path, d::Action::Overwrite)) a.refusal = "you may not replace this file";
        a.may_replace = !a.refusal;
        const auto fate = replaced.fateOf(*file);
        a.too_large = fate == Fate::TooLarge;

        if (!file->encryption_iv.empty()) {
            const auto known = d::ContentFacts::of(vaultId, {file->encryption_iv});
            if (const auto it = known.find(file->encryption_iv); it != known.end()) a.modified_at = it->second.modified_at;
        }
        // Only the two files' own dates: when the one that is there was uploaded says nothing about its content.
        a.older = asked.modified_at && a.modified_at && *asked.modified_at < *a.modified_at;

        std::optional<vh::vault::facts::Digest> digest;
        if (asked.digest) {
            digest = vh::vault::facts::digestFromHex(*asked.digest);
            if (!digest) throw Invalid("a digest is 64 lower-case hex digits: the BLAKE2b-256 of the content");
        }
        if (gate.allows(path, d::Action::Read)) d::compare(a, *engine, *file, path, asked, digest);
        if (fate && a.may_replace && a.same != "now") fates.insert(*fate);
        out.push_back(std::move(a));
    }
    report.asks = asks(actor);
    // Versions keep only what is on this server's disk: a content that is only in the bucket goes the trash's way.
    const bool versions = fates.empty() ? replaced.versions() : fates == std::set{Fate::Version};
    report.kept = versions ? "version" : report.kept_seconds > 0 ? "trash" : "nothing";
    if (report.kept == "trash")
        if (const auto disk = vh::trash::disk()) report.low_space = disk->low();
    const bool loses = fates.contains(Fate::Lost) || fates.contains(Fate::TooLarge);
    report.ask = !versions && (report.asks || (loses && vh::db::query::identities::User::asksBeforeLosing(actor->id, vaultId)));
    using Sync = vh::rbac::permission::vault::sync::SyncConfigPermissions;
    report.may_keep_versions = !replaced.versions() && !readOnly &&
        vh::rbac::resolver::Vault::has<Sync>({.user = actor, .permission = Sync::Edit, .vault_id = vaultId});
    return report;
}

bool asks(const Actor& actor) {
    requireActor(actor);
    return vh::db::query::identities::User::asksBeforeReplace(actor->id);
}

void setAsks(const Actor& actor, const bool ask) {
    requireActor(actor);
    vh::db::query::identities::User::setAsksBeforeReplace(actor->id, ask);
}

void setAsksIn(const Actor& actor, const uint32_t vaultId, const bool ask) {
    requireActor(actor);
    vh::db::query::identities::User::setAsksBeforeLosing(actor->id, vaultId, ask);
}

std::vector<Unasked> unaskedIn(const Actor& actor) {
    requireActor(actor);
    const auto said = vh::db::query::identities::User::vaultsUnasked(actor->id);
    std::vector<Unasked> out;
    if (said.empty()) return out;
    for (const auto& v : vaults::listAccessible(actor))
        if (said.contains(v.vault->id)) out.push_back({.vault_id = v.vault->id, .vault_name = v.vault->name});
    std::ranges::sort(out, {}, &Unasked::vault_name);
    return out;
}

nlohmann::json toJson(const Report& report) {
    auto files = nlohmann::json::array();
    const auto at = [](const std::optional<std::time_t>& t) { return t ? nlohmann::json(static_cast<int64_t>(*t)) : nlohmann::json(nullptr); };
    const auto text = [](const std::string& s) { return s.empty() ? nlohmann::json(nullptr) : nlohmann::json(s); };
    for (const auto& a : report.files) {
        const bool file = a.there == "file";
        files.push_back({{"name", a.name}, {"there", a.there}, {"content_version", text(a.content_version)},
                         {"size_bytes", file ? nlohmann::json(a.size_bytes) : nlohmann::json(nullptr)},
                         {"stored_at", file ? nlohmann::json(static_cast<int64_t>(a.stored_at)) : nlohmann::json(nullptr)},
                         {"modified_at", at(a.modified_at)}, {"may_replace", a.may_replace},
                         {"refusal", a.refusal ? nlohmann::json(*a.refusal) : nlohmann::json(nullptr)},
                         {"comparable", a.comparable}, {"same", text(a.same)}, {"same_since", at(a.same_since)},
                         {"too_large", a.too_large}, {"older", a.older}, {"free_name", text(a.free_name)}});
    }
    return {{"files", std::move(files)}, {"kept", report.kept}, {"kept_seconds", report.kept_seconds},
            {"low_space", report.low_space}, {"ask", report.ask}, {"asks", report.asks},
            {"may_keep_versions", report.may_keep_versions}};
}

}
