#pragma once

#include "ops/Actor.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// Before files are uploaded: which names are taken, and what is known of what is there, so that a person can be asked once
// whether to replace it, keep both, or leave it. ws fs.replace.check; the console and Desktop ask with it.
//
// Read only. Who: Lookup says what is there, Overwrite whether the caller may replace it, and only Read lets a content be
// compared (whoever may not read a file must not be able to test guesses at it).
namespace vh::ops::replace {

inline constexpr std::size_t kMaxFiles = 1000;

struct Asked {
    std::string name;                             // below the folder; it may have folders of its own (a dropped folder)
    uint64_t size_bytes{};
    std::optional<std::time_t> modified_at{};     // the file's own date where it comes from
    std::optional<std::string> digest{};          // BLAKE2b-256 of its content, hex. Only asked for when `comparable`
};

struct Answer {
    std::string name;
    std::string there{};                          // nothing | file | folder | other
    // Of a file that is there:
    std::string content_version{};                // what the upload has to replace (if_match)
    uint64_t size_bytes{};
    std::time_t stored_at{};                      // when it was stored or changed here
    std::optional<std::time_t> modified_at{};     // its own date, if the client that sent it said
    bool may_replace{false};
    std::optional<std::string> refusal{};         // why not
    bool comparable{false};                       // a digest can tell more: a content of this size was or is there
    std::string same{};                           // "" (not known to be) | now | earlier
    std::optional<std::time_t> same_since{};      // earlier: when that content was stored
    bool too_large{false};                        // for the trash: once replaced, what is there can't be brought back
    bool older{false};                            // its own date is before the own date of what is there
    std::string free_name{};                      // to keep both: not taken, nor given to another file of this call
};

struct Report {
    std::vector<Answer> files;
    // What becomes of the contents that would be replaced now: "version" (earlier versions keep all of them), "trash" (for
    // kept_seconds, at least one of them), or "nothing" (one would have to go there, and the vault has none).
    std::string kept{};
    int64_t kept_seconds{};
    bool low_space{false};                        // trash: this server is low on disk space, so it may go earlier
    // Whether to ask at all. Not where versions keep what is replaced; and not somebody who asked not to be (setAsks), as long as
    // the trash can give it back, or they said the same for this vault (setAsksIn).
    bool ask{true};
    bool asks{true};                              // the caller's own choice (asks())
    bool may_keep_versions{false};                // off here, and the caller may switch local versioning on
};

[[nodiscard]] Report check(const Actor& actor, uint32_t vaultId, const std::string& folder,
                           const std::vector<Asked>& files);

// Whether this person wants the question. Their own choice, for every client and vault.
[[nodiscard]] bool asks(const Actor& actor);
void setAsks(const Actor& actor, bool ask);       // true also ends what setAsksIn said
// For somebody who doesn't want the question: whether they are asked all the same in this vault when the trash can't keep what is
// replaced. A vault that isn't there is no error: the answer must not tell which ones are.
void setAsksIn(const Actor& actor, uint32_t vaultId, bool ask);
// Where they said so, of the vaults they can open now, by name. It counts only where the trash can't keep what is replaced.
struct Unasked {
    uint32_t vault_id{};
    std::string vault_name{};
};
[[nodiscard]] std::vector<Unasked> unaskedIn(const Actor& actor);

[[nodiscard]] nlohmann::json toJson(const Report& report);

}
