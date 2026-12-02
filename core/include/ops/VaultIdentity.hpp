#pragma once

#include "ops/Actor.hpp"
#include "vault/Fwd.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// A vault's identity check (design/core/identity-gates.md; auth/identity/Gate.hpp): ws vault.identity.set and
// vault.identity.status, `vh vault identity set|status`.
namespace vh::ops::vault_identity {

struct Change {
    unsigned int vault_id{};
    std::optional<bool> required{};
    std::optional<bool> allow_s3{};
    std::optional<bool> allow_shares{};
};

// What a change cut off: gateway credentials that reached the vault through a bucket bound to it, and live share
// links on it.
struct CutOffCredential {
    uint32_t id{};
    std::string name;
    std::string access_key;
    uint32_t principal_user_id{};
};
struct CutOffLink {
    std::string id;
    std::optional<std::string> name;
};

struct Result {
    std::shared_ptr<vault::model::Vault> vault;
    bool changed{false};
    std::vector<CutOffCredential> s3_credentials;
    std::vector<CutOffLink> share_links;
    std::vector<std::string> warnings;
};

// Needs the vault's Edit permission. Turning a gate on needs nothing more; turning the vault's off, or allowing S3 or
// share links on a protected vault, needs the caller's sign-in to be identity verified
// (auth::identity::requireVerifiedForChange). Refused on a vault held as another server's copy (its core's settings,
// carried by the mirror). Audited vault.identity.set.
Result set(const Actor& actor, const Change& change);

// The vault's identity check as its View permission shows it (warnings when S3 or share links are allowed on a
// protected vault).
Result status(const Actor& actor, unsigned int vaultId);

// {vault_id, identity_check, changed, cut_off: {s3_credentials: [...], share_links: [...]}, warnings?}
[[nodiscard]] nlohmann::json toJson(const Result& result);

}
