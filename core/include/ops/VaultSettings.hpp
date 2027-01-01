#pragma once

#include "ops/Actor.hpp"

#include <nlohmann/json.hpp>
#include <spdlog/common.h>

#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// A changed setting of a vault in the audit trail, as ops::config has it for the server's: who, which vault, each setting that differs
// from what to what, over which channel. Whatever changes one writes it inside record(), which compares the vault's tables
// (db::query::vault::Settings) before and after, so what is told is what was saved. A save that changes nothing leaves no event; a
// refused one (refusals()) names the settings and no value. The events carry the vault's id: ops::audit shows them only to whoever may
// see that vault.
//
// A new column of those tables is a setting, and gets a name and a kind in fields(), or none, and goes into kNoSettings
// (VaultSettings.cpp). Until then it is told without its values, and VaultSettingsAudit.* fails.
namespace vh::ops::vault_settings {

inline constexpr std::string_view kChange = "vault.settings.change";
// The actions of all events about a vault's settings (the local limit once had its own).
[[nodiscard]] const std::vector<std::string>& actions();

enum class Kind {
    Word,       // as it is stored
    Text,       // somebody's own words, in quotes and not at any length
    Switch,     // on, off
    Size,       // 10GB
    Quota,      // the same, 0 is unlimited
    Time,       // in seconds: 5m, 30d
    ListEvery,  // the same, 0 is never
    User,       // by name
    ApiKey,     // by number: a credential's own values are in no table of a vault
    State,      // of a bucket: in use or paused
    Secret,     // never told, only that it was set, changed or cleared
};

struct Field {
    std::string_view column;   // "vault.quota"
    std::string_view name;     // what it is called in an event: "quota", "sync.interval"
    Kind kind{Kind::Word};
    std::string_view unset{"not set"};
};
[[nodiscard]] std::span<const Field> fields();
// Ids, dates and what a sync pass found: columns that are no setting.
[[nodiscard]] std::span<const std::string_view> noSettings();

struct Told {
    std::string settings;   // comma separated, for the event's details
    std::string text;       // "quota from 10GB to 20GB, sync.interval from 5m to 15m"
};
// Between two answers of db::query::vault::Settings::all. A bucket that came or went is told by vault.remote.add and .remove.
[[nodiscard]] Told changes(const nlohmann::json& was, const nlohmann::json& now);

// What the event says beside that.
struct Event {
    std::string action{kChange};
    std::string tag{"ops::vaults"};
    nlohmann::json details = nlohmann::json::object();
    spdlog::level::level_enum level{spdlog::level::info};
    std::vector<std::pair<std::string, std::string>> more{};   // a setting kept elsewhere: its name, and "from 30d to 90d"
    std::string note{};                                        // goes on the message
};

// Runs `write` and records what it changed, also where it failed half way.
void record(const Actor& actor, uint32_t vaultId, const std::function<void(Event&)>& write, Event event = {});

// Runs a change and has its refusal recorded before that goes on to the caller (ops/Told.hpp says what is none). `asked` names the
// settings, comma separated, and is asked for only then.
void refusals(const Actor& actor, uint32_t vaultId, const std::function<std::string()>& asked, const std::function<void()>& change,
              const Event& event = {});

}
