#pragma once

#include "share/Grant.hpp"

#include <ctime>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json_fwd.hpp>
#include "db/Fwd.hpp"

namespace vh::share {

// The console path a link opens at. The token goes in the URL fragment, which browsers never send to the server or
// put in `Referer`, so it stays out of access logs and other sites (#327).
inline constexpr std::string_view kPublicSharePath = "/share#";

// A public link's direct download: the file (or the folder as a ZIP) with no page in between. The recipient's browser
// must send the token, so it travels in the query, which the packaged nginx site never logs (#327). The page of an
// email-validated download sends its visitor here with the session that confirmed their address.
inline constexpr std::string_view kDirectDownloadPath = "/download/link?t=";

struct Link {
    // Somebody an email-validated link is for. No address: added before migration 217 and not used since.
    struct Recipient {
        std::optional<std::string> email{};
        uint32_t vault_role_id{};
    };

    std::string id;
    std::string token_lookup_id;
    std::vector<uint8_t> token_hash;
    uint32_t created_by{};
    std::optional<uint32_t> updated_by;
    std::optional<uint32_t> revoked_by;
    uint32_t vault_id{};
    uint32_t root_entry_id{};
    std::string root_path{"/"};
    TargetType target_type{TargetType::Directory};
    LinkType link_type{LinkType::Access};
    AccessMode access_mode{AccessMode::Public};
    uint32_t allowed_ops{};
    std::optional<std::string> name;
    std::optional<std::string> public_label;
    std::optional<std::string> description;
    std::optional<std::time_t> expires_at;
    std::optional<std::time_t> revoked_at;
    std::optional<std::time_t> disabled_at;
    std::time_t created_at{};
    std::time_t updated_at{};
    std::optional<std::time_t> last_accessed_at;
    uint64_t access_count{};
    uint64_t download_count{};
    uint64_t upload_count{};
    std::optional<uint32_t> max_downloads;
    std::optional<uint32_t> max_upload_files;
    std::optional<uint64_t> max_upload_size_bytes;
    std::optional<uint64_t> max_upload_total_bytes;
    DuplicatePolicy duplicate_policy{DuplicatePolicy::Reject};
    std::vector<std::string> allowed_mime_types;
    std::vector<std::string> blocked_mime_types;
    std::vector<std::string> allowed_extensions;
    std::vector<std::string> blocked_extensions;
    std::string metadata{"{}"};
    std::optional<std::string> front{};  // the linked server it opens at, by node id; none: this one (design/sharing/links.md)
    std::optional<std::string> address{};  // which public address of that server; none: its first. A package's as well
    bool notify{true};  // its maker wants to know what became of downloads (share/Transfers.hpp)
    // For whoever manages the link; only Manager's management calls fill them in (ShareStore::loadAudience).
    std::vector<Recipient> recipients{};
    std::optional<uint32_t> vault_role_id{};  // what the link's own visitors get

    Link() = default;
    explicit Link(pqxx::row_ref row);

    [[nodiscard]] Grant grant() const;
    [[nodiscard]] bool isExpired(std::time_t now) const;
    [[nodiscard]] bool isRevoked() const;
    [[nodiscard]] bool isDisabled() const;
    [[nodiscard]] bool isActive(std::time_t now) const;
    [[nodiscard]] bool requiresEmail() const;
    // The link can be handed out as a direct download (GET /download/link): anyone may open it, and it grants what a
    // file (or a folder's ZIP, which also lists) needs.
    [[nodiscard]] bool allowsDirectDownload() const;
    // Where the link opens, behind the server's address: a public download starts at once, everything else has a page.
    // At a linked server's, `home` is this server's node id: that is whom the other one asks.
    [[nodiscard]] std::string path(std::string_view publicToken, std::string_view home = {}) const;
    [[nodiscard]] nlohmann::json toManagementJson() const;
    [[nodiscard]] nlohmann::json toPublicJson() const;
};

void to_json(nlohmann::json& j, const Link& link);

}
