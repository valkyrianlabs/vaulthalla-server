#pragma once

#include "crypto/SecretKey.hpp"

#include <array>
#include <cstdint>
#include <ctime>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

// What is known of a sealed generation's content besides its bytes (content_facts, migration 210): a fingerprint, to tell a
// person that the file they upload is what is there already or was there before, and the content's own modification date.
//
// The database must not say which files are equal, or let anybody who reads it test a guess. So the plain content's hash
// never reaches it. What does is
//
//     fingerprint = BLAKE2b-256(key = K, generation ‖ digest)      digest = BLAKE2b-256(content)
//     K           = BLAKE2b-256(key = the vault key the generation is sealed with, "vaulthalla/content-fingerprint/v1")
//
// (RFC 7693's keyed mode, libsodium's crypto_generichash). The generation is unique to each sealing, so equal contents have
// unrelated fingerprints. Without the vault key it is noise; with it one digest can be checked against one generation.
namespace vh::vault::facts {

using Digest = std::array<uint8_t, 32>;        // of a plain content: never stored, never logged
using Fingerprint = std::array<uint8_t, 32>;

// Of the content that was just sealed as `generation`. Travels on the file's model to its row (db::query::fs::ContentFacts).
struct Facts {
    std::string generation;
    std::optional<Fingerprint> fingerprint{};
    std::optional<std::time_t> modified_at{};  // nullopt: nobody said, or as `resealed_from` has it
    std::string resealed_from{};               // the same content sealed again: what is known of that generation holds
    std::optional<Digest> digest{};            // for this write only, to see that nothing changes
};

// The content's digest, fed in order.
class Hash {
public:
    Hash();
    ~Hash();
    Hash(Hash&&) noexcept;
    Hash& operator=(Hash&&) noexcept;
    Hash(const Hash&) = delete;
    Hash& operator=(const Hash&) = delete;

    void update(std::span<const uint8_t> content);
    [[nodiscard]] Digest digest() const;       // of what came so far

private:
    struct State;
    std::unique_ptr<State> state_;
};
[[nodiscard]] Digest digestOf(std::span<const uint8_t> content);

[[nodiscard]] Fingerprint fingerprint(const crypto::SecretKey& vaultKey, std::string_view generation, const Digest& digest);
[[nodiscard]] std::shared_ptr<const Facts> known(const crypto::SecretKey& vaultKey, const std::string& generation,
                                                 const Digest& digest, const std::string& resealedFrom = {});
// These (none are fine) with the client's date of the file, of content sealed as `generation`.
[[nodiscard]] std::shared_ptr<const Facts> dated(const std::shared_ptr<const Facts>& facts, const std::string& generation,
                                                 std::optional<std::time_t> modifiedAt);
[[nodiscard]] bool equal(const Fingerprint& a, const Fingerprint& b);

// 64 lower-case hex digits, as clients send a digest. nullopt: it isn't one.
[[nodiscard]] std::optional<Digest> digestFromHex(std::string_view hex);

}
