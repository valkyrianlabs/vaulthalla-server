#pragma once

#include "diag/guess/Guess.hpp"
#include "diag/redact/Redactor.hpp"
#include "health/Findings.hpp"
#include "log/Tail.hpp"
#include "ops/Actor.hpp"

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

// Finding out what is wrong: what `vh diag` shows, and the likely causes of health findings. Only reading, and only what the account may
// read elsewhere: each function asks for the permission its data has on the other surfaces, and none leaves an event in the audit trail,
// as the Health pages don't. What comes from logs, names or a provider stands in fields of its own, never in a hint's words.
namespace vh::ops::diagnose {

// Sets `likely` on each finding. For whoever may see the findings. Changes of settings count only for who may read the audit trail:
// otherwise `missing` says so. Never throws: what can't be read is missing, too.
void addLikely(const Actor& actor, vh::health::Snapshot& snapshot) noexcept;
// The same for one finding, from facts already gathered: which of `changes` is about a credential, and which vault's it is.
[[nodiscard]] std::optional<diag::guess::Happened> happened(const std::string& action, const std::string& message, std::uint64_t at);

// What is wrong now, the worst first, each with its likely causes and what was or can be done about it, and what was fixed in
// the last day. admin.stats.view.
[[nodiscard]] nlohmann::json summary(const Actor& actor);

// One finding as health.findings.list has it, by its class; NotFound when it isn't there now. admin.stats.view.
[[nodiscard]] nlohmann::json explain(const Actor& actor, const std::string& cls);

// One sync run (contract model SyncRun) with its vault: as stats.vault.sync.runs, for the vault's owner and who may see its stats.
[[nodiscard]] nlohmann::json run(const Actor& actor, std::uint64_t id);

// A move, a copy or a rename (a number), or an upload through a share link (a uuid): as recent_operation_errors, for who may see its
// vault's stats or the server's.
[[nodiscard]] nlohmann::json operation(const Actor& actor, const std::string& id);

inline constexpr std::uint64_t kDefaultAround = 30, kMostAround = 24 * 60;   // minutes to each side
// The events (ops::health::events) and the sync runs at work around a time. admin.stats.view; changed settings need admin.audits.view, a
// vault's runs the right to see its stats. What was left out is named in `omitted`.
[[nodiscard]] nlohmann::json around(const Actor& actor, std::uint64_t at, std::uint64_t minutes = kDefaultAround);

inline constexpr std::size_t kDefaultLines = 200, kMostLines = 2000;
// The end of the server's log, redacted (diag/redact). Super admins only: no permission covers the log, which tells of everybody.
// There is no way to have it unredacted here. Fails when the names to replace can't be read.
[[nodiscard]] nlohmann::json logs(const Actor& actor, std::optional<std::uint64_t> since, std::size_t lines = kDefaultLines);
// The same of entries already read.
[[nodiscard]] nlohmann::json redacted(std::vector<vh::log::Entry> entries, vh::diag::redact::Known known, std::optional<std::uint64_t> since,
                                      std::size_t lines);

// The settings that aren't at their defaults (ops::config::differingSettings). Super admins only, as the settings.
[[nodiscard]] nlohmann::json config(const Actor& actor);

// Tests only: where logs() reads, instead of the log's directory.
void setLogDirectoryForTesting(std::optional<std::filesystem::path> dir);

}
