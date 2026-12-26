#pragma once

#include "fs/Fwd.hpp"
#include "storage/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

#include <chrono>
#include <cstdint>
#include <ctime>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// How much of a vault each of its buckets holds in its current content, and how this server knows (design/sync/progress.md
// "Copies"). From the database and the disk alone: no request to the provider.
namespace vh::sync::parity {

// What says that a bucket holds a file's current content, the strongest first.
enum class Proof : uint8_t {
    Listed,     // the provider's own list named the object, and nothing was sent since (Row::listed_at)
    Checksum,   // the provider's answer to the upload carried the checksum of what was sent
    Records     // only this server's records of a finished upload
};
// Why a bucket doesn't hold it.
enum class Missing : uint8_t {
    Waiting,       // goes with the next pass
    Conflict,      // both sides changed: somebody has to decide
    Incoming,      // the bucket has newer content, which comes here
    NotSent,       // a mirror that waits for somebody (RemotePolicy::MirrorHold) leaves it
    InUse,         // still being written through the mount
    Archived,      // not on this server's disk, and archived wherever there is a copy
    Unavailable,   // not on this server's disk, and the bucket that has it can't be read now
    Lost           // neither on disk nor in any bucket
};
[[nodiscard]] const char* toString(Proof proof) noexcept;
[[nodiscard]] const char* toString(Missing why) noexcept;

struct Row {
    uint32_t file_id{};
    std::optional<uint32_t> parent_id;
    std::string path;   // in the vault
    std::string generation;   // which content of the file: generationOf()
    uint64_t bytes{};
    std::optional<Proof> held{};
    Missing missing{Missing::Waiting};   // when not held
};

struct Table {
    std::vector<Row> rows;                   // the vault's live files, by path
    std::optional<std::time_t> listed_at;    // the last complete listing of the bucket that still says something
    std::time_t computed_at{};
};

// Names a file's content: the nonce it was sealed with, or its hash. Empty when it has neither.
[[nodiscard]] std::string generationOf(const fs::model::File& file);

[[nodiscard]] Table survey(const storage::CloudEngine& engine, const storage::Remote& remote);

// survey(), shared by everyone who asks within a few seconds (longer for a vault that takes long to survey).
[[nodiscard]] std::shared_ptr<const Table> recent(const storage::CloudEngine& engine, const storage::Remote& remote);
// The next recent() looks again (tests, and a pass that ended).
void expire(vault::model::RemoteRef remote);

}
