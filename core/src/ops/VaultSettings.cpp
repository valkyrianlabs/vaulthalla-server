#include "ops/VaultSettings.hpp"

#include "audit/Trail.hpp"
#include "config/util.hpp"
#include "db/query/vault/Settings.hpp"
#include "identities/Manager.hpp"
#include "log/Registry.hpp"
#include "ops/Told.hpp"
#include "rbac/identities/User.hpp"
#include "units/Size.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <mutex>
#include <optional>

namespace vh::ops::vault_settings {

namespace {

using Row = nlohmann::json;
using Stored = vh::db::query::vault::Settings;

constexpr std::array kFields{
    Field{"vault.name", "name", Kind::Text},
    Field{"vault.description", "description", Kind::Text},
    Field{"vault.quota", "quota", Kind::Quota},
    Field{"vault.owner_id", "owner", Kind::User},
    Field{"vault.slug", "slug"},
    Field{"vault.fuse_name", "fuse_name"},
    Field{"vault.is_active", "is_active", Kind::Switch},
    Field{"vault.allow_fs_write", "allow_fs_write", Kind::Switch},
    Field{"vault.require_identity_check", "identity_check.required", Kind::Switch},
    Field{"vault.identity_allow_s3", "identity_check.allow_s3", Kind::Switch},
    Field{"vault.identity_allow_shares", "identity_check.allow_shares", Kind::Switch},
    Field{"s3.encrypt_upstream", "encrypt_upstream", Kind::Switch},
    Field{"s3.local_limit_bytes", "local_limit", Kind::Size},
    Field{"vault_remote.api_key_id", "api_key", Kind::ApiKey},
    Field{"vault_remote.bucket", "bucket"},
    Field{"vault_remote.storage_tier_id", "storage_tier", Kind::Word, "the provider's default"},
    Field{"vault_remote.name", "remote_name"},
    Field{"vault_remote.read_rank", "read_rank", Kind::Word, "by price"},
    Field{"vault_remote.state", "state", Kind::State},
    Field{"sync.interval", "sync.interval", Kind::Time},
    Field{"sync.enabled", "sync.enabled", Kind::Switch},
    Field{"fsync.conflict_policy", "sync.conflict_policy"},
    Field{"rsync.strategy", "sync.strategy"},
    Field{"rsync.conflict_policy", "sync.conflict_policy"},
    Field{"rsync.list_every_seconds", "sync.list_every", Kind::ListEvery, "automatic"},
    Field{"rsync.max_remote_index_age_seconds", "sync.max_remote_index_age", Kind::Time, "unlimited"},
    Field{"rsync.s3_budget_list_requests", "sync.s3_request_budget.list_requests", Kind::Word, "unlimited"},
    Field{"rsync.s3_budget_head_requests", "sync.s3_request_budget.head_requests", Kind::Word, "unlimited"},
    Field{"rsync.s3_budget_get_requests", "sync.s3_request_budget.get_requests", Kind::Word, "unlimited"},
    Field{"rsync.s3_budget_put_requests", "sync.s3_request_budget.put_requests", Kind::Word, "unlimited"},
    Field{"rsync.s3_budget_copy_requests", "sync.s3_request_budget.copy_requests", Kind::Word, "unlimited"},
    Field{"rsync.s3_budget_delete_requests", "sync.s3_request_budget.delete_requests", Kind::Word, "unlimited"},
    Field{"rsync.s3_budget_downloaded_bytes", "sync.s3_request_budget.downloaded_bytes", Kind::Size, "unlimited"},
    Field{"vault_recovery_policy.trash_keep_seconds", "trash.keep", Kind::Time, "the server's"},
    Field{"vault_recovery_policy.trash_max_bytes", "trash.max_size", Kind::Size},
    Field{"vault_recovery_policy.mode", "recovery.mode"},
    Field{"vault_recovery_policy.snapshot_quota_bytes", "recovery.snapshot_quota", Kind::Size},
    Field{"vault_recovery_policy.cost_alert_monthly", "recovery.cost_alert_monthly"},
    Field{"vault_recovery_policy.cost_alert_currency", "recovery.cost_alert_currency"},
    Field{"vault_recovery_policy.local_versioning", "recovery.local_versioning", Kind::Switch},
    Field{"vault_recovery_policy.version_keep_last", "recovery.keep_last"},
    Field{"vault_recovery_policy.version_max_age_days", "recovery.max_age_days"},
    Field{"vault_recovery_policy.version_quota_bytes", "recovery.version_quota", Kind::Size},
    Field{"vault_recovery_policy.abort_incomplete_multipart_days", "recovery.abort_incomplete_multipart_days"},
};

constexpr auto kNoSettings = std::to_array<std::string_view>({
    "vault.id", "vault.uid", "vault.created_at", "vault.updated_at", "vault.deleted_at", "vault.mount_point",
    "vault.type",            // with the bucket: vault.remote.attach, .detach
    "s3.vault_id", "s3.local_bytes", "s3.local_measured_at", "s3.local_stays",
    "s3.storage_layout",     // follows encrypt_upstream; else vault.layout.*
    "sync.id", "sync.vault_id", "sync.last_sync_at", "sync.last_success_at", "sync.created_at", "sync.updated_at",
    "fsync.sync_id", "rsync.sync_id", "rsync.tell_unsent",
    "vault_recovery_policy.vault_id", "vault_recovery_policy.updated_at", "vault_recovery_policy.updated_by",
    "vault_remote.id", "vault_remote.vault_id", "vault_remote.added_at", "vault_remote.active_at", "vault_remote.manifest_publish",
    "vault_remote.bucket_probe", "vault_remote.listed_at", "vault_remote.stopped_at", "vault_remote.unsent_files",
    "vault_remote.unsent_bytes", "vault_remote.unsent_at"});

// Somebody's words on one line of a log, and not a page of them.
std::string quotedText(const std::string& text) {
    constexpr std::size_t kMost = 120;
    auto end = std::min(text.size(), kMost);
    while (end < text.size() && end > 0 && (static_cast<unsigned char>(text[end]) & 0xC0) == 0x80) --end;   // not inside a character
    std::string out = "'" + text.substr(0, end) + (end < text.size() ? "…'" : "'");
    std::ranges::replace_if(out, [](const unsigned char c) { return c < 0x20 || c == 0x7F; }, ' ');
    return out;
}

std::string accountName(const uint32_t id) {
    const auto user = vh::identities::manager().user(id);
    return user ? user->name() : "account " + std::to_string(id);
}

std::string valueOf(const Field& field, const Row& value) {
    if (value.is_null() || (value.is_string() && value.get_ref<const std::string&>().empty())) return std::string(field.unset);
    switch (field.kind) {
        case Kind::Word: return value.is_string() ? value.get<std::string>() : value.dump();
        case Kind::Text: return quotedText(value.get<std::string>());
        case Kind::Switch: return value.get<bool>() ? "on" : "off";
        case Kind::Size: return units::exactSize(value.get<uint64_t>());
        case Kind::Quota: return value.get<uint64_t>() ? units::exactSize(value.get<uint64_t>()) : "unlimited";
        case Kind::Time: return vh::config::durationToString(std::chrono::seconds(value.get<int64_t>()));
        case Kind::ListEvery:
            return value.get<int64_t>() ? vh::config::durationToString(std::chrono::seconds(value.get<int64_t>())) : "never";
        case Kind::User: return accountName(value.get<uint32_t>());
        case Kind::ApiKey: return "number " + value.dump();
        // Filling and active change by themselves.
        case Kind::State: return value == "paused" ? "paused" : value == "removing" ? "being removed" : "in use";
        case Kind::Secret: break;
    }
    return {};
}

Row columnOf(const Row& row, const std::string& column) { return row.is_object() && row.contains(column) ? row.at(column) : Row(nullptr); }

void add(Told& out, const std::string& name, const std::string& words) {
    out.settings += (out.settings.empty() ? "" : ",") + name;
    out.text += (out.text.empty() ? "" : ", ") + name + " " + words;
}

// One row of a table before and after. `of`: goes before the names.
void compareRow(Told& out, const std::string_view table, const Row& was, const Row& now, const std::string& of = {}) {
    const auto prefix = std::string(table) + ".";
    for (const auto& field : kFields) {
        if (!field.column.starts_with(prefix)) continue;
        const std::string column(field.column.substr(prefix.size()));
        const auto before = columnOf(was, column), after = columnOf(now, column);
        if (before == after) continue;
        const auto name = of + std::string(field.name);
        if (field.kind == Kind::Secret) add(out, name, told::secretInWords(!before.is_null(), !after.is_null()));
        else if (const auto from = valueOf(field, before), to = valueOf(field, after); from != to || field.kind == Kind::Text)
            add(out, name, "from " + from + " to " + to);
    }
    // Nobody has said yet what it is: it might be a secret.
    for (const auto& [column, after] : now.items()) {
        const auto full = prefix + column;
        if (std::ranges::find(kFields, full, &Field::column) != kFields.end() || std::ranges::contains(kNoSettings, full)) continue;
        if (const auto before = columnOf(was, column); before != after)
            add(out, of + column, told::secretInWords(!before.is_null(), !after.is_null()));
    }
}

std::string vaultInWords(const Row& stored, const uint32_t vaultId) {
    const auto name = stored.contains("vault") ? columnOf(stored.at("vault"), "name") : Row(nullptr);
    return (name.is_string() ? "vault " + quotedText(name.get<std::string>()) + " (" : std::string("vault (")) + std::to_string(vaultId) + ")";
}

// Two saves of one vault at once: each tells its own changes.
std::mutex& savesOf(const uint32_t vaultId) {
    static std::array<std::mutex, 32> all;
    return all[vaultId % all.size()];
}

void tellChange(const Actor& actor, const uint32_t vaultId, const Row& was, const Event& event) {
    Told told;
    try {
        told = changes(was, Stored::all(vaultId));
    } catch (const std::exception& e) {
        log::Registry::audit()->error("[{}] {} changed {}; what it is now couldn't be read for this event: {}", event.tag, actor->name(),
                                      vaultInWords(was, vaultId), e.what());
        return;
    }
    for (const auto& [name, words] : event.more) add(told, name, words);
    if (told.settings.empty()) return;
    auto details = event.details;
    details["changed"] = told.settings;
    details["effect"] = "now";
    told::addChannel(details);
    vh::audit::record({.action = event.action, .actor_id = actor->id, .actor = actor->name(), .vault_id = vaultId,
                       .details = std::move(details)},
                      "[" + event.tag + "] " + actor->name() + " changed " + vaultInWords(was, vaultId) + ": " + told.text + event.note,
                      event.level);
}

}

const std::vector<std::string>& actions() {
    static const std::vector<std::string> kActions{std::string(kChange), "vault.identity.set", "vault.recovery.set", "trash.keep.set",
                                                   "vault.remote.set", "vault.local_limit.set"};
    return kActions;
}

std::span<const Field> fields() { return kFields; }

std::span<const std::string_view> noSettings() { return kNoSettings; }

Told changes(const nlohmann::json& was, const nlohmann::json& now) {
    Told out;
    for (const auto table : Stored::kTables) {
        const std::string name(table);
        if (!was.contains(name) || !now.contains(name)) continue;
        if (table != "vault_remote") {
            compareRow(out, table, was.at(name), now.at(name));
            continue;
        }
        const auto& remotes = now.at(name);
        for (const auto& remote : remotes) {
            const auto before = std::ranges::find_if(was.at(name), [&](const Row& r) { return r.at("id") == remote.at("id"); });
            if (before == was.at(name).end()) continue;
            compareRow(out, table, *before, remote, remotes.size() > 1 ? "remote " + before->at("name").get<std::string>() + "." : "");
        }
    }
    return out;
}

void record(const Actor& actor, const uint32_t vaultId, const std::function<void(Event&)>& write, Event event) {
    const std::scoped_lock lock(savesOf(vaultId));
    const auto was = Stored::all(vaultId);
    try {
        write(event);
    } catch (...) {
        tellChange(actor, vaultId, was, event);
        throw;
    }
    tellChange(actor, vaultId, was, event);
}

void refusals(const Actor& actor, const uint32_t vaultId, const std::function<std::string()>& asked, const std::function<void()>& change,
              const Event& event) {
    told::onRefusal(change, [&](const told::Refusal& refusal) {
        std::string names, vault = "vault (" + std::to_string(vaultId) + ")";
        bool known = false;
        try {
            const auto stored = Stored::all(vaultId);
            known = !stored.empty();
            vault = vaultInWords(stored, vaultId);
            names = asked();
        } catch (const std::exception&) {
            // what was asked, or the vault, can't be read
        }
        nlohmann::json details{{"asked", names}, {"code", refusal.code}};
        if (!known) details["asked_vault"] = vaultId;
        const auto from = told::addChannel(details);
        vh::audit::record({.action = event.action, .outcome = refusal.outcome,
                           .actor_id = actor ? std::optional<uint32_t>(actor->id) : std::nullopt,
                           .actor = actor ? actor->name() : std::string{},
                           .vault_id = known ? std::optional(vaultId) : std::nullopt, .details = std::move(details)},
                          "[" + event.tag + "] " + (actor ? actor->name() : std::string("somebody who isn't signed in")) + " could not change " +
                              (names.empty() ? std::string("the settings") : names) + " of " + vault + from + ": " + refusal.why,
                          spdlog::level::warn);
    }, true);
}

}
