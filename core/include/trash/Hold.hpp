#pragma once

#include "fs/Fwd.hpp"
#include "recovery/Store.hpp"
#include "storage/Fwd.hpp"
#include "vault/Fwd.hpp"

#include <pqxx/transaction>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// The trash (design: .claude/context/trash.md): what a delete or a replacement takes away stays for a set time, with its
// content, on this server and in every bucket. A bucket's object simply isn't deleted before that time is over; on this
// disk the sealed bytes move to the recovery store (recovery/Store.hpp), so nothing at the file's old place is in the way.
namespace vh::trash {

// What sync took away or replaced here, because it changed in a bucket: nobody here was asked, so it stays at least this long
// whatever the trash's time says, and no limit on the trash's size counts it meanwhile. Only a full disk ends it
// (trash/Room.hpp).
inline constexpr std::chrono::seconds kSyncWindow = std::chrono::hours(24);
// The trash of a vault with a bucket can't be switched off or set below this.
inline constexpr std::chrono::seconds kFloor = std::chrono::hours(1);
inline constexpr std::chrono::seconds kLongest = std::chrono::hours(8760);

struct Keep {
    std::chrono::seconds time{};             // how long a file waits; 0: the vault has no trash
    std::optional<int64_t> setting{};        // the vault's own, seconds; without one it follows the server
    std::chrono::seconds server{};           // config.yaml trash.keep
    std::chrono::seconds floor{};            // kFloor, or 0 without a bucket
    // For what sync took away or replaced.
    [[nodiscard]] std::chrono::seconds bySync() const { return std::max(time, kSyncWindow); }
};
[[nodiscard]] Keep keepOf(const storage::Engine& engine);
// The same for a setting that isn't stored yet.
[[nodiscard]] Keep keepWith(const storage::Engine& engine, std::optional<int64_t> setting);

struct How {
    std::string_view cause{"deleted"};       // deleted | replaced | sync
    bool by_program{false};                  // the mounted drive or the S3 gateway: nobody was asked
    bool elsewhere{false};                   // deleted by another server that writes to the same bucket: waits as with "sync"
};

// The trash takes no room of its own for the file's content: a snapshot or an earlier version keeps it, or will.
[[nodiscard]] bool needsNoRoom(const storage::Engine& engine, const fs::model::File& file);
// It isn't on this disk, needs no room, or a bucket provably holds it: deleting it can be undone whatever the trash may take.
[[nodiscard]] bool isKeptElsewhere(const storage::Engine& engine, const fs::model::File& file);

// Whoever takes a file away calls, under the file's content lock with the row re-read:
//
//     auto hold = trash::Hold::stage(engine, row, how); // the bytes, before the transaction; throws: nothing is deleted
//     Transactions::exec(…, [&](pqxx::work& txn) { hold.trash(txn, user); });
//     hold.committed();
//     …unlink the backing file…
//
// A file without bytes on this disk is held by its buckets alone. An upload's staging file never waits. One that is larger
// than the trash may be isn't kept: whoever deletes it was told before (ops::trash::check).
class Hold {
public:
    [[nodiscard]] static Hold stage(const storage::Engine& engine, const fs::model::File& file, const How& how = {});
    Hold(Hold&&) noexcept = default;
    Hold& operator=(Hold&&) = delete;
    Hold(const Hold&) = delete;
    Hold& operator=(const Hold&) = delete;
    ~Hold() = default;                       // unfinished: the staged bytes go, the file stays as it is

    // The file's rows go and its trash row comes, with all they said.
    void trash(pqxx::work& txn, std::optional<uint32_t> user);
    // Only the content, for a row somebody else writes (a linked server's copy): its blob and what it is sealed with, on
    // the newest trash row of the file's uid.
    void note(pqxx::work& txn);
    void committed() noexcept;

private:
    Hold() = default;
    void endIfNowhere() const noexcept;
    std::shared_ptr<const storage::Engine> engine_;
    std::shared_ptr<fs::model::File> file_;
    How how_;
    recovery::store::VaultRef vault_{};
    std::optional<recovery::store::Capture> capture_;
    bool resealed_{false};                   // it lay on this disk unsealed (older builds): sealed for the store
    bool ends_{false};                       // a staging file
    bool copy_{false};                       // of another server's vault: that one's log says what ends
    bool too_large_{false};                  // for the trash: only a bucket can still hold it
    bool elsewhere_{false};                  // sync takes it away, it isn't on this disk, and another bucket holds it
    std::vector<uint32_t> superseded_;
};

// What would become of what a file holds, were another content to take its place now. Asked once for many files.
class WhenReplaced {
public:
    explicit WhenReplaced(const storage::Engine& engine);
    enum class Fate {
        Version,                             // an earlier version keeps it, here or in its bucket
        Trash,                               // it waits in the trash
        TooLarge,                            // it is larger than the trash may be, and lost
        Lost,                                // the vault has no trash
    };
    // nullopt: it holds nothing.
    [[nodiscard]] std::optional<Fate> fateOf(const fs::model::File& file) const;
    [[nodiscard]] bool versions() const { return versions_; }        // local versioning is on
    [[nodiscard]] std::chrono::seconds time() const { return time_; }

private:
    const storage::Engine& engine_;
    bool versions_{false}, bucketVersions_{false};
    std::chrono::seconds time_{};
    std::optional<uintmax_t> largest_;
};

// What a file holds, before another content takes its place. The file goes on; what it held waits as a row of its own.
// recovery::local::versions::retain, which every writer calls, uses it where local versioning doesn't keep the content.
class Replaced {
public:
    struct Why {
        std::optional<uint32_t> user{};
        bool sync{false};                    // sync brought the new content, not anybody here: never thinned either
        bool asked{false};                   // a person was asked, or restored something: never thinned (Trash::thin)
        const vault::facts::Facts* next{};   // of the new content, if known: nothing is kept when it is the same
        bool must_keep{false};               // throws ops::Refused "not_kept" rather than let it go
    };
    // Nothing (active() false): the vault has no trash or is another server's, or there is no content that would be lost.
    // Throws when it can't be kept: the write must not go on.
    [[nodiscard]] static Replaced stage(const storage::Engine& engine, const fs::model::File& prior, const Why& why);
    Replaced(Replaced&&) noexcept = default;
    Replaced& operator=(Replaced&&) = delete;
    Replaced(const Replaced&) = delete;
    Replaced& operator=(const Replaced&) = delete;
    ~Replaced() = default;                   // unfinished: the staged bytes go, the file stays as it is

    [[nodiscard]] bool active() const { return file_ != 0; }
    void attach(pqxx::work& txn);            // before the file's rows change
    void committed() noexcept;
    void abort() noexcept;

private:
    Replaced() = default;
    uint32_t file_{};
    std::string path_;
    recovery::store::VaultRef vault_{};
    std::optional<recovery::store::Capture> capture_;
    std::optional<std::pair<std::string, unsigned int>> resealed_;
    std::optional<uint32_t> user_;
    bool sync_{false}, thin_{true};
    std::vector<uint32_t> superseded_;
};

}
