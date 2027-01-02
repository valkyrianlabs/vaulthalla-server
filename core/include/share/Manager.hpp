#pragma once

#include "share/CodeDelivery.hpp"
#include "db/model/ListQueryParams.hpp"
#include "diag/Failure.hpp"
#include "rbac/Actor.hpp"
#include "rbac/permission/Override.hpp"
#include "rbac/role/Vault.hpp"
#include "share/Link.hpp"
#include "share/Principal.hpp"
#include "share/Scope.hpp"
#include "share/Session.hpp"
#include "share/Transfers.hpp"
#include "share/Upload.hpp"
#include "share/Fwd.hpp"

#include <ctime>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace vh::share {
namespace rbac_role = vh::rbac::role;

struct AuthorizationDecision {
    bool allowed{false};
    std::string reason{"denied"};
};

class ShareAuthorizer {
public:
    virtual ~ShareAuthorizer() = default;

    [[nodiscard]] virtual AuthorizationDecision canCreateLink(const rbac::Actor& actor, const Link& link) const = 0;
    [[nodiscard]] virtual AuthorizationDecision canUpdateLink(const rbac::Actor& actor, const Link& existing, const Link& updated) const = 0;
    [[nodiscard]] virtual AuthorizationDecision canManageLink(const rbac::Actor& actor, const Link& link) const = 0;
    [[nodiscard]] virtual AuthorizationDecision canListVaultLinks(const rbac::Actor& actor, uint32_t vaultId) const = 0;
};

class ShareStore {
public:
    struct RecipientAssignmentInput {
        std::string email;
        std::vector<uint8_t> email_hash;
        uint32_t vault_role_id{};
        std::vector<rbac::permission::Override> overrides;
    };

    virtual ~ShareStore() = default;

    virtual std::shared_ptr<Link> createLink(const std::shared_ptr<Link>& link) = 0;
    virtual std::shared_ptr<Link> getLink(const std::string& id) = 0;
    virtual std::shared_ptr<Link> getLinkByLookupId(const std::string& lookupId) = 0;
    virtual std::vector<std::shared_ptr<Link>> listLinksForUser(uint32_t userId, const db::model::ListQueryParams& params) = 0;
    virtual std::vector<std::shared_ptr<Link>> listLinksForVault(uint32_t vaultId, const db::model::ListQueryParams& params) = 0;
    virtual std::shared_ptr<Link> updateLink(const std::shared_ptr<Link>& link) = 0;
    virtual void revokeLink(const std::string& id, uint32_t revokedBy) = 0;
    virtual void rotateLinkToken(
        const std::string& id,
        const std::string& lookupId,
        const std::vector<uint8_t>& tokenHash,
        uint32_t updatedBy
    ) = 0;
    virtual void touchLinkAccess(const std::string& id) = 0;
    virtual void incrementDownload(const std::string& id) = 0;
    // Counts a download unless the link reached max_downloads (atomic in the database store).
    virtual bool consumeDownload(const std::string& id) {
        const auto link = getLink(id);
        if (!link) return false;
        if (link->max_downloads && link->download_count >= *link->max_downloads) return false;
        incrementDownload(id);
        return true;
    }
    virtual void incrementUpload(const std::string&) { throw std::logic_error("Share upload store is unavailable"); }
    virtual void upsertVaultRoleForShare(const std::string&, uint32_t, const std::shared_ptr<rbac_role::Vault>&) {}
    virtual std::shared_ptr<rbac_role::Vault> getVaultRoleForShare(const std::string&) { return nullptr; }
    virtual std::shared_ptr<rbac_role::Vault> getRecipientVaultRoleForShare(
        const std::string&,
        const std::vector<uint8_t>&
    ) { return nullptr; }
    virtual std::shared_ptr<rbac_role::Vault> getVaultRoleTemplate(uint32_t id) {
        auto role = std::make_shared<rbac_role::Vault>(
            id == 2 ? rbac_role::Vault::Reader() :
            id == 3 ? rbac_role::Vault::Contributor() :
            rbac_role::Vault::ImplicitDeny()
        );
        role->id = id == 0 ? 1 : id;
        return role;
    }
    virtual std::shared_ptr<rbac_role::Vault> getVaultRoleTemplateByName(const std::string& name) {
        auto role = std::make_shared<rbac_role::Vault>(
            name == "reader" || name == "share_browse_download" ? rbac_role::Vault::Reader() :
            name == "contributor" || name == "share_upload_dropbox" || name == "share_contributor_scoped" ? rbac_role::Vault::Contributor() :
            name == "share_download_only" ? rbac_role::Vault::Custom(
                "share_download_only",
                "Share-focused role template for downloading files without broader mutation privileges.",
                rbac::role::vault::Base::Custom(
                    rbac::permission::vault::Roles::None(),
                    rbac::permission::vault::Sync::None(),
                    rbac::permission::vault::Filesystem::DownloadOnly()
                )
            ) :
            name == "share_preview_read" ? rbac_role::Vault::Guest() :
            rbac_role::Vault::ImplicitDeny()
        );
        role->id = name == "implicit_deny" ? 1 :
                   name == "contributor" || name == "share_upload_dropbox" || name == "share_contributor_scoped" ? 3 :
                   2;
        return role;
    }
    virtual void upsertPublicVaultRoleAssignment(
        const std::string& shareId,
        uint32_t vaultId,
        uint32_t roleId,
        const std::vector<rbac::permission::Override>& overrides
    ) {
        auto role = getVaultRoleTemplate(roleId);
        if (!role) throw std::runtime_error("Share vault role template is unavailable");
        role = std::make_shared<rbac_role::Vault>(*role);
        role->assignment_id = roleId;
        role->assign(roleId, "public", vaultId);
        role->fs.overrides = overrides;
        upsertVaultRoleForShare(shareId, vaultId, role);
    }
    virtual uint32_t upsertValidatedRecipient(const std::string&, const std::string& /*email*/, const std::vector<uint8_t>&) {
        throw std::logic_error("Share recipient store is unavailable");
    }
    virtual void upsertRecipientVaultRoleAssignment(
        const std::string&,
        uint32_t,
        uint32_t,
        uint32_t,
        const std::vector<rbac::permission::Override>&
    ) {}
    virtual void replaceRecipientVaultRoleAssignments(
        const std::string&,
        uint32_t,
        const std::vector<RecipientAssignmentInput>&
    ) {
        throw std::logic_error("Share recipient replacement store is unavailable");
    }
    virtual void removeVaultRoleForShare(const std::string&) {}
    // Whether the package `shareId` opens is for the person with this address (EmailChallenge::hashEmail).
    virtual bool isPackageRecipient(const std::string&, const std::vector<uint8_t>&) { return false; }
    // Fills in who the links are for (Link::recipients, Link::vault_role_id).
    virtual void loadAudience(const std::vector<std::shared_ptr<Link>>&) {}
    // What became of the links' downloads, by link id.
    virtual std::unordered_map<std::string, transfers::Summary> downloadsOf(const std::vector<std::string>&) { return {}; }
    // The address of a recipient of whom only the hash was kept.
    virtual void rememberRecipient(const std::string& /*shareId*/, const std::string& /*email*/, const std::vector<uint8_t>&) {}

    virtual std::shared_ptr<Session> createSession(const std::shared_ptr<Session>& session) = 0;
    virtual std::shared_ptr<Session> getSession(const std::string& id) = 0;
    virtual std::shared_ptr<Session> getSessionByLookupId(const std::string& lookupId) = 0;
    virtual void verifySession(const std::string& sessionId, const std::vector<uint8_t>& emailHash) = 0;
    virtual void touchSession(const std::string& sessionId) = 0;
    // Moves the session's expiry to `until`, never earlier than it is and never past the link's own.
    virtual void extendSession(const std::string& sessionId, std::time_t until) = 0;
    virtual void revokeSession(const std::string& sessionId) = 0;
    virtual void revokeSessionsForShare(const std::string& shareId) = 0;

    virtual std::shared_ptr<EmailChallenge> createEmailChallenge(const std::shared_ptr<EmailChallenge>& challenge) = 0;
    virtual std::shared_ptr<EmailChallenge> getEmailChallenge(const std::string& id) = 0;
    virtual std::shared_ptr<EmailChallenge> getActiveEmailChallenge(
        const std::string& shareId,
        const std::vector<uint8_t>& emailHash
    ) = 0;
    virtual void recordEmailChallengeAttempt(const std::string& challengeId) = 0;
    virtual void consumeEmailChallenge(const std::string& challengeId) = 0;

    virtual void appendAuditEvent(const std::shared_ptr<AuditEvent>& event) = 0;

    virtual std::shared_ptr<Upload> createUpload(const std::shared_ptr<Upload>&) {
        throw std::logic_error("Share upload store is unavailable");
    }
    virtual std::shared_ptr<Upload> getUpload(const std::string&) {
        throw std::logic_error("Share upload store is unavailable");
    }
    virtual void addUploadReceivedBytes(const std::string&, uint64_t) {
        throw std::logic_error("Share upload store is unavailable");
    }
    virtual void completeUpload(const std::string&, uint32_t, const std::string&, const std::string&) {
        throw std::logic_error("Share upload store is unavailable");
    }
    virtual void failUpload(const std::string&, const diag::Failure&) {
        throw std::logic_error("Share upload store is unavailable");
    }
    virtual void cancelUpload(const std::string&) {
        throw std::logic_error("Share upload store is unavailable");
    }
    virtual uint64_t sumCompletedUploadBytes(const std::string&) {
        throw std::logic_error("Share upload store is unavailable");
    }
    virtual uint64_t countCompletedUploadFiles(const std::string&) {
        throw std::logic_error("Share upload store is unavailable");
    }
    virtual std::vector<std::shared_ptr<Upload>> listStaleActiveUploads(std::time_t, uint64_t) {
        throw std::logic_error("Share upload store is unavailable");
    }
};

struct ManagerOptions {
    std::time_t session_ttl_seconds{3600};
    std::time_t challenge_ttl_seconds{900};
    uint32_t challenge_max_attempts{6};
    // The largest file of an upload link that names no limit itself; 0: none. What the server and the vault take
    // (transfer.max_file_bytes, the vault's free space) is checked where the upload begins.
    uint64_t default_max_upload_size_bytes{};
    uint64_t max_upload_chunk_size_bytes{256u * 1024u};
    std::time_t stale_upload_ttl_seconds{6 * 60 * 60};
    uint64_t stale_upload_sweep_limit{100};
    std::function<std::time_t()> clock{[] { return std::time(nullptr); }};
    std::function<std::string()> challenge_code_generator{};
    // How verification codes reach recipients (#317). Null: the operator's email provider (makeEmailChallengeCodeSender).
    std::shared_ptr<ChallengeCodeSender> challenge_code_sender{};
};

struct RoleAssignmentRequest {
    std::optional<uint32_t> vault_role_id{};
    std::optional<std::string> vault_role_name{};
    std::vector<rbac::permission::Override> overrides{};
};

struct RecipientRoleAssignmentRequest {
    std::string email;
    RoleAssignmentRequest role;
};

struct CreateLinkRequest {
    Link link;
    std::optional<RoleAssignmentRequest> public_role{};
    std::vector<RecipientRoleAssignmentRequest> recipients{};
};

// Where a package opens (the web console's page for its recipient), and where it is downloaded; the tokens travel as above.
inline constexpr std::string_view kPackagePath = "/gift#";
inline constexpr std::string_view kPackageDownloadPath = "/download/package?t=";

// How long after its last byte an interrupted share download can be continued (a day).
inline constexpr std::time_t kDownloadSessionSeconds = 24 * 3600;

// Why a link doesn't take a file (ops::Refused): the uploader is told, in the words that come with it.
inline constexpr const char* kUploadTooLargeCode = "share_file_too_large";
inline constexpr const char* kUploadTypeCode = "share_file_type";
inline constexpr const char* kUploadFullCode = "share_upload_full";

struct CreateLinkResult {
    std::shared_ptr<Link> link;
    std::string public_token;
    std::string public_url_path;  // the link's page
    std::string url_path;         // the address to send: Link::path
};

struct UpdateLinkRequest {
    std::shared_ptr<Link> link;
    std::optional<RoleAssignmentRequest> public_role;
    std::optional<std::vector<RecipientRoleAssignmentRequest>> recipients;
};

struct RotateLinkTokenResult {
    std::shared_ptr<Link> link;
    std::string public_token;
    std::string public_url_path;
    std::string url_path;
};

// What a public token is presented for. The key of a package opens no share, and a share's no package.
enum class LinkKind { Share, Package };

enum class OpenSessionStatus { Ready, EmailRequired };

struct OpenSessionResult {
    OpenSessionStatus status{OpenSessionStatus::Ready};
    std::shared_ptr<Link> link;
    std::shared_ptr<Session> session;
    std::string session_token;

    [[nodiscard]] bool ready() const noexcept { return status == OpenSessionStatus::Ready; }
};

struct StartEmailChallengeRequest {
    std::optional<std::string> public_token;
    std::optional<std::string> session_token;
    std::string email;
    std::optional<std::string> ip_address;
    std::optional<std::string> user_agent;
    LinkKind kind{LinkKind::Share};
};

struct StartEmailChallengeResult {
    std::shared_ptr<Link> link;
    std::shared_ptr<Session> session;
    std::shared_ptr<EmailChallenge> challenge;
    std::string session_token;
    std::string verification_code;
};

struct ConfirmEmailChallengeRequest {
    std::string challenge_id;
    std::string session_id;
    std::string session_token;
    std::string code;
    LinkKind kind{LinkKind::Share};
};

struct ConfirmEmailChallengeResult {
    std::shared_ptr<Session> session;
    bool verified{false};
};

struct ShareAccessAuditTarget {
    uint32_t vault_id{};
    uint32_t target_entry_id{};
    std::string target_path;
};

struct ShareAccessAuditRequest {
    std::string event_type;
    ShareAccessAuditTarget target;
    AuditStatus status{AuditStatus::Success};
    std::optional<uint64_t> bytes_transferred;
    std::optional<std::string> error_code;
    std::optional<std::string> error_message;
};

struct StartUploadRequest {
    Principal principal;
    uint32_t target_parent_entry_id{};
    std::string target_path;
    std::string original_filename;
    std::string resolved_filename;
    uint64_t expected_size_bytes{};
    std::optional<std::string> mime_type{};
    // The most the lane it comes in on can carry, whatever the link says; 0: any size.
    uint64_t lane_max_bytes{};
};

struct StartUploadResult {
    std::shared_ptr<Upload> upload;
    uint64_t max_chunk_size_bytes{};
    uint64_t max_transfer_size_bytes{};  // 0: no limit
    DuplicatePolicy duplicate_policy{DuplicatePolicy::Reject};
};

struct FinishUploadRequest {
    Principal principal;
    std::string upload_id;
    uint32_t created_entry_id{};
    std::string content_hash;
    std::optional<std::string> mime_type;
};

struct StaleUploadSweepRequest {
    std::time_t older_than_seconds{};
    uint64_t limit{};
};

struct StaleUploadSweepResult {
    uint64_t scanned{};
    uint64_t failed{};
};

class Manager {
public:
    Manager();
    explicit Manager(ManagerOptions options);
    Manager(
        std::shared_ptr<ShareStore> store,
        std::shared_ptr<ShareAuthorizer> authorizer,
        ManagerOptions options = {}
    );

    [[nodiscard]] CreateLinkResult createLink(const rbac::Actor& actor, CreateLinkRequest request);
    [[nodiscard]] std::shared_ptr<Link> getLinkForManagement(const rbac::Actor& actor, const std::string& id);
    [[nodiscard]] std::vector<std::shared_ptr<Link>> listLinksForUser(
        const rbac::Actor& actor,
        const db::model::ListQueryParams& params
    );
    [[nodiscard]] std::vector<std::shared_ptr<Link>> listLinksForVault(
        const rbac::Actor& actor,
        uint32_t vaultId,
        const db::model::ListQueryParams& params
    );
    // What became of the downloads of links the caller got from here, by link id.
    [[nodiscard]] std::unordered_map<std::string, transfers::Summary> downloadsOf(const std::vector<std::string>& ids);
    [[nodiscard]] std::shared_ptr<Link> updateLink(const rbac::Actor& actor, UpdateLinkRequest request);
    void revokeLink(const rbac::Actor& actor, const std::string& id);
    [[nodiscard]] RotateLinkTokenResult rotateLinkToken(const rbac::Actor& actor, const std::string& id);

    [[nodiscard]] std::shared_ptr<Link> resolvePublicLink(std::string_view publicToken, LinkKind kind = LinkKind::Share);
    [[nodiscard]] OpenSessionResult openPublicSession(
        std::string_view publicToken,
        std::optional<std::string> ipAddress = std::nullopt,
        std::optional<std::string> userAgent = std::nullopt,
        LinkKind kind = LinkKind::Share
    );
    [[nodiscard]] StartEmailChallengeResult startEmailChallenge(StartEmailChallengeRequest request);
    [[nodiscard]] ConfirmEmailChallengeResult confirmEmailChallenge(ConfirmEmailChallengeRequest request);
    [[nodiscard]] std::shared_ptr<Principal> resolvePrincipal(
        std::string_view sessionToken,
        std::optional<std::string> ipAddress = std::nullopt,
        std::optional<std::string> userAgent = std::nullopt
    );
    // Whether a download that already runs may go on: not once its link was revoked, disabled or rotated, its session
    // revoked, or sharing switched off. One that merely expired meanwhile may finish.
    [[nodiscard]] bool downloadMayContinue(const Principal& principal) const;
    // Keeps the visitor's session open for a day from now, a package's for a week (within the link's expiry), so that a
    // long download that breaks off can be continued.
    void keepDownloadSession(const Principal& principal);
    // The same for somebody who is uploading: 90 GB over a home connection take most of a day, a visit lasts an hour.
    // `principal` holds as long as the session does then.
    void keepUploadSession(Principal& principal);
    [[nodiscard]] ScopeDecision authorize(
        const Principal& principal,
        Operation operation,
        std::string_view requestedPath,
        std::optional<TargetType> targetType = std::nullopt,
        std::optional<uint32_t> vaultId = std::nullopt
    );
    [[nodiscard]] ScopeDecision authorize(
        const rbac::Actor& actor,
        Operation operation,
        std::string_view requestedPath,
        std::optional<TargetType> targetType = std::nullopt,
        std::optional<uint32_t> vaultId = std::nullopt
    );
    void appendAccessAuditEvent(const Principal& principal, ShareAccessAuditRequest request);
    void incrementDownloadCount(const Principal& principal);
    // One logical download against max_downloads; false (and a denied audit event) once the limit is reached.
    [[nodiscard]] bool consumeDownload(const Principal& principal);

    [[nodiscard]] StartUploadResult startUpload(StartUploadRequest request);
    void recordUploadChunk(const Principal& principal, const std::string& uploadId, uint64_t bytes);
    void finishUpload(FinishUploadRequest request);
    void cancelUpload(const Principal& principal, const std::string& uploadId);
    void failUpload(const Principal& principal, const std::string& uploadId, const std::string& error, const diag::Reason& why = {});
    [[nodiscard]] StaleUploadSweepResult sweepStaleUploads(StaleUploadSweepRequest request = {});

private:
    std::shared_ptr<ShareStore> store_;
    std::shared_ptr<ShareAuthorizer> authorizer_;
    ManagerOptions options_;
    std::shared_ptr<ChallengeCodeSender> codeSender_;

    // Email-validated links can't be opened without email delivery: refuse creating them, and refuse starting their
    // challenges, with a clear error instead of a code nobody receives (#317).
    void requireCodeDelivery() const;
};

}
