// The opaque_v1 request rules (design/encryption/01-provider-blind-storage.md §4.3), enforced in one place for every
// request a Controller sends while Controller::setOpaqueLayout(true): see Controller::enforceRequestPolicy.

#include "storage/s3/Controller.hpp"
#include <vl/vaultfmt/ObjectKeys.hpp>

#include <fmt/format.h>

#include <algorithm>
#include <array>
#include <cctype>

namespace vh::storage::s3 {

namespace policy_detail {

thread_local bool foreignReadAllowed = false;
thread_local bool legacyCleanupAllowed = false;

std::string lowered(std::string s) {
    std::ranges::transform(s, s.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string_view opName(const RequestOp op) {
    switch (op) {
    case RequestOp::Put: return "PUT";
    case RequestOp::Get: return "GET";
    case RequestOp::Head: return "HEAD";
    case RequestOp::Delete: return "DELETE";
    case RequestOp::List: return "LIST";
    case RequestOp::ListVersions: return "LIST versions";
    case RequestOp::HeadVersion: return "HEAD version";
    case RequestOp::Copy: return "COPY";
    case RequestOp::MetadataRewrite: return "metadata rewrite";
    case RequestOp::DeleteVersion: return "DELETE version";
    case RequestOp::Restore: return "RESTORE";
    }
    return "request";
}

// Headers that would tell the provider something about the content (§4.3 rule 2); x-amz-meta-* are rule 1.
constexpr std::array<std::string_view, 7> kForbiddenHeaders{
    "content-disposition", "content-encoding", "content-language", "cache-control",
    "expires", "x-amz-tagging", "x-amz-website-redirect-location"};

[[noreturn]] void refuse(const RequestOp op, const std::string& why) {
    throw OpaqueRequestRefused(fmt::format("opaque_v1 refuses this {}: {}", opName(op), why));
}

}

ScopedForeignObjectRead::ScopedForeignObjectRead() noexcept : previous_(policy_detail::foreignReadAllowed) {
    policy_detail::foreignReadAllowed = true;
}

ScopedForeignObjectRead::~ScopedForeignObjectRead() { policy_detail::foreignReadAllowed = previous_; }

bool ScopedForeignObjectRead::active() noexcept { return policy_detail::foreignReadAllowed; }

ScopedLegacyLayoutCleanup::ScopedLegacyLayoutCleanup() noexcept : previous_(policy_detail::legacyCleanupAllowed) {
    policy_detail::legacyCleanupAllowed = true;
}

ScopedLegacyLayoutCleanup::~ScopedLegacyLayoutCleanup() { policy_detail::legacyCleanupAllowed = previous_; }

bool ScopedLegacyLayoutCleanup::active() noexcept { return policy_detail::legacyCleanupAllowed; }

void Controller::enforceRequestPolicy(const RequestOp op, std::string_view key, const RequestOptions* options,
                                      const std::string_view secondKey) const {
    while (key.starts_with('/')) key.remove_prefix(1);
    // Vaulthalla's own objects (manifests, segments, key envelopes, probes) are read back to open the vault: in an
    // archive class it could not be opened. They never carry a storage class, whatever the vault's layout and tier.
    // A copy writes its second key.
    auto written = op == RequestOp::Copy ? secondKey : key;
    while (written.starts_with('/')) written.remove_prefix(1);
    if (options && written.starts_with(".vaulthalla/"))
        for (const auto& [name, value] : options->system_headers)
            if (policy_detail::lowered(name) == "x-amz-storage-class")
                throw BookkeepingClassRefused(fmt::format("{} is one of the vault's own objects and never takes a "
                                                          "storage class ({})", written, value));
    if (!opaqueLayout()) return;
    namespace keys = vl::vaultfmt::keys;

    if (op == RequestOp::MetadataRewrite)
        policy_detail::refuse(op, "objects carry no metadata to rewrite");

    if (op == RequestOp::List || op == RequestOp::ListVersions) {
        // Never a key name in a query string: the prefixes are o/ or .vaulthalla/… (or nothing).
        if (!keys::isAllowedListPrefix(key)) policy_detail::refuse(op, "the listing prefix is not o/ or .vaulthalla/");
    } else if (!keys::isAllowedKey(key)) {
        const bool read = op == RequestOp::Get || op == RequestOp::Head;
        // The layout migration's cleanup of the legacy versions it inventoried (#373): HEAD and DELETE only.
        const bool cleanup = op == RequestOp::Head || op == RequestOp::HeadVersion || op == RequestOp::Delete ||
                             op == RequestOp::DeleteVersion;
        if (!(read && ScopedForeignObjectRead::active()) && !(cleanup && ScopedLegacyLayoutCleanup::active()))
            policy_detail::refuse(op, "the key is neither o/<uid> nor a .vaulthalla/ object");
    }

    if (op == RequestOp::Copy) {
        auto dest = secondKey;
        while (dest.starts_with('/')) dest.remove_prefix(1);
        if (dest != key) policy_detail::refuse(op, "a copy goes onto its own key only (provider-version restore)");
    }

    if (!options) return;
    if (!options->metadata.empty()) policy_detail::refuse(op, "x-amz-meta-* is never sent");
    for (const auto& [name, value] : options->system_headers) {
        const auto lower = policy_detail::lowered(name);
        if (lower.starts_with("x-amz-meta-")) policy_detail::refuse(op, "x-amz-meta-* is never sent");
        if (std::ranges::find(policy_detail::kForbiddenHeaders, lower) != policy_detail::kForbiddenHeaders.end())
            policy_detail::refuse(op, "header " + lower + " is never sent");
        if (lower == "content-type" && policy_detail::lowered(value) != "application/octet-stream")
            policy_detail::refuse(op, "Content-Type is application/octet-stream only");
        if (lower == "x-amz-metadata-directive" && policy_detail::lowered(value) != "copy")
            policy_detail::refuse(op, "metadata is never replaced");
    }
}

}
