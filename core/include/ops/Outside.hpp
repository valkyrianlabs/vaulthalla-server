#pragma once

#include "ops/Actor.hpp"
#include "units/Size.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

// What somebody changed in a bucket without Vaulthalla, and the versions this server kept of it (sync/Outside.hpp,
// .claude/context/outside-changes.md): `vh vault sync outside …`, sync.outside.* over ws, the Sync page of the console and of
// Desktop.
//
// Who (a file is judged at the path it has, or had: ops/RecoveryAccess.hpp):
//   list, files   Lookup on the file. Others are left out without a word; an event without one the caller may see isn't there
//   decide        + Overwrite on the file, and what restoring from the trash needs where a deleted one comes back
//   hold          decide on at least one of the event's files
// Audited sync.outside.decide and sync.outside.hold; every file that comes back trash.restore.
namespace vh::ops::outside {

inline constexpr const char* UPLOAD_CONFIRM = "outside_upload";   // NeedsConfirmation: what goes up again is large
inline constexpr uint64_t kLargeUpload = units::kGB;              // that many bytes, or
inline constexpr uint64_t kManyUploads = 1000;                    // that many files
inline constexpr std::size_t kPage = 200;
// decide() begins no further file after this long; `left` says how many are still open.
inline constexpr unsigned int kMaxSeconds = 20;

struct Event {
    uint64_t id{};
    uint32_t vault_id{};
    std::string vault_name{};
    std::optional<uint32_t> remote_id{};
    std::string remote_name{};
    std::optional<std::string> provider{}, bucket{};   // the bucket's own name: for who may see the vault's settings
    std::time_t started_at{}, last_at{};
    // Of what nobody has decided about yet and the caller may see.
    uint64_t files{}, changed{}, deleted{}, both{};
    uint64_t kept_files{}, kept_bytes{};               // what this server has of their other version, sealed
    uint64_t not_here{}, not_fetched{}, let_go{};      // and why it has none: only the bucket had it | the bucket's version could
                                                       // not be kept | the room was needed
    std::optional<double> share{};                     // of the vault's files, in percent
    bool large{};
    std::optional<std::time_t> ends_at{};              // what is kept goes then; none: when somebody decides, or the room is needed
    bool held{};                                       // somebody asked to keep it until they decide
    uint64_t limit_bytes{};                            // vaults.smart_versioning.limit_gb
    bool can_hold{}, may_decide{};
    std::optional<uint64_t> free_bytes{};              // on this server's disk; only with can_hold
    // What the trash can take of kept_bytes once somebody decides: the rest is gone then, and nothing else leaves the trash for
    // it. none: all of it, or the caller may not decide.
    std::optional<uint64_t> trash_room_bytes{};
};
[[nodiscard]] std::vector<Event> list(const Actor& actor, std::optional<uint32_t> vaultId = std::nullopt);   // the newest first

// Vaults whose buckets are changed without Vaulthalla time and again, and still go by time (auto): a setting that names who is
// in charge would fit better. Only for who may change it, and while smart versioning looks after the vault.
inline constexpr uint64_t kOften = 3;                             // events,
inline constexpr int kOftenDays = 30;                             // within so many days
struct Often {
    uint32_t vault_id{};
    std::string vault_name{};
    uint64_t events{};
};
[[nodiscard]] std::vector<Often> often(const Actor& actor, std::optional<uint32_t> vaultId = std::nullopt);

struct File {
    struct Version {
        uint64_t bytes{};
        std::time_t modified_at{};
    };
    uint64_t id{};
    std::string path{};
    std::string what{};                                // changed | deleted | both
    std::string now{};                                 // whose version the file has: bucket | server
    std::optional<Version> mine{}, theirs{};
    std::string state{};                               // of the other version: kept | not_here | not_fetched | let_go
    uint32_t in_between{};                             // further versions from the bucket that are kept as well
};
struct Files {
    uint64_t total{}, offset{};
    std::vector<File> files{};                         // by path
};
[[nodiscard]] Files files(const Actor& actor, uint64_t eventId, uint64_t offset = 0, std::size_t limit = kPage);

enum class Decision {
    Keep,     // as it is now
    Mine,     // the last version made through Vaulthalla
    Theirs    // the bucket's, where the version of this server won
};
[[nodiscard]] Decision decisionFrom(const std::string& text);   // keep | mine | theirs
struct Ask {
    std::vector<uint64_t> ids{};                       // done in this order; none: all that is open of the event
    Decision decision{};
    bool confirm{};
};
struct Report {
    uint64_t files{};                                  // decided now
    uint64_t back{};                                   // of them with another content than before
    uint64_t no_version{};                             // of them what can't come back, as this server has nothing of it
    uint64_t failed{};
    struct Failed {
        std::string path{}, error{};
    };
    std::vector<Failed> errors{};                      // the first of them
    uint64_t left{};                                   // not begun, for lack of time: ask again, with the last so many of `ids`
};
// Whatever goes wrong with one file is in the report; the others go on, and that one stays open. Bringing back all of an event
// leaves out what was saved here again since. Throws Conflict while somebody else decides about the same event.
//
// What a decision replaces goes to the trash, and so does what was kept and isn't needed any more.
Report decide(const Actor& actor, uint64_t eventId, const Ask& ask);

// Keeps what doesn't fit into the limit all the same, until somebody decides or the room is needed.
void hold(const Actor& actor, uint64_t eventId);

[[nodiscard]] nlohmann::json toJson(const Event& event);
[[nodiscard]] nlohmann::json toJson(const Often& often);
[[nodiscard]] nlohmann::json toJson(const Files& files);
[[nodiscard]] nlohmann::json toJson(const Report& report);

}
