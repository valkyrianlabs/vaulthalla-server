#pragma once

#include "aws/Credentials.hpp"
#include "aws/RolesAnywhere.hpp"
#include "storage/PlaintextReader.hpp"
#include "storage/s3/curl/Http.hpp"

#include <vl/sigv4/types.hpp>
#include <vl/sigv4/x509.hpp>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

// Temporary AWS credentials from IAM Roles Anywhere (CreateSession): one cached session per configuration.
//
//  - Created on first use, renewed when less than 5 minutes or a fifth of its life remains, whichever is longer.
//  - Single-flight: one CreateSession per configuration at a time. While the old session is still valid other callers
//    keep using it; without one they wait for the answer.
//  - Never falls back to anything else. A failed renewal keeps the old session until it expires; after that every
//    caller gets SessionError with AWS's own message.
//  - A failed attempt is not repeated for 30 seconds, doubling to 5 minutes, so a vault with a broken role does not
//    call AWS once per request.
namespace vh::aws {

// No usable AWS session. A vault treats it as "the content is unavailable": the message is AWS's own.
class SessionError final : public storage::ContentUnavailable {
public:
    enum class Kind : std::uint8_t {
        Refused,       // AWS answered and said no
        Unreachable,   // no answer
        Certificate,   // this side could not produce a usable certificate
    };
    SessionError(Kind kind, const std::string& code, const std::string& message)
        : ContentUnavailable(message, {.code = kind == Kind::Refused       ? diag::Code::AwsSignInRefused
                                               : kind == Kind::Unreachable ? diag::Code::AwsSignInUnreachable
                                                                           : diag::Code::AwsCertificate,
                                       .upstream = diag::upstream(0, code)}),
          kind_(kind), code_(code) {}
    [[nodiscard]] Kind kind() const noexcept { return kind_; }
    [[nodiscard]] const std::string& code() const noexcept { return code_; }   // "AccessDeniedException", ...

private:
    Kind kind_;
    std::string code_;
};

// A session AWS issued. Move-only; its credentials are wiped with it.
struct Session {
    SigningCredentials credentials;
    vl::sigv4::TimePoint created, expires;
    vl::sigv4::TimePoint certificate_expires;   // of the certificate it was traded for
};

// How one configuration's sessions are doing (health, `vh api-key info`). No secrets.
struct SessionStatus {
    std::string label;      // "API key 'archive'"
    std::string role_arn;
    CertificateSource source{CertificateSource::Managed};
    std::optional<vl::sigv4::TimePoint> certificate_expires;   // Files only: of the certificate last used
    std::optional<vl::sigv4::TimePoint> expires;         // of the session in hand, when there is one
    std::optional<vl::sigv4::TimePoint> failing_since;   // the first failed attempt since the last success
    std::string error;                                   // the last failure's message
    bool usable{};                                       // a session that has not expired is in hand
};

// What an operator is told about, once each time it happens.
enum class SessionEvent : std::uint8_t {
    RenewalFailing,        // the first failure while the session in hand still works
    Unavailable,           // no session any more: everything that uses the configuration is refused
    Recovered,             // a session again after either of those
    CertificateExpiring,   // a certificate file with less than kCertificateWarning left
};
inline constexpr std::chrono::days kCertificateWarning{14};

class Sessions {
public:
    using Transport = std::function<storage::s3::curl::http::Response(const storage::s3::curl::http::Request&)>;
    using Now = std::function<vl::sigv4::TimePoint()>;
    // The certificate to sign CreateSession with, made or read afresh each time. Throws std::runtime_error.
    using IdentitySource = std::function<vl::sigv4::x509::Identity(const RolesAnywhere&, vl::sigv4::TimePoint)>;
    // Called without locks held.
    using Notify = std::function<void(const SessionStatus&, SessionEvent)>;

    struct Options {
        Transport transport;
        Now now;
        IdentitySource identity;
        Notify notify;
    };

    explicit Sessions(Options options);

    // The current session's credentials, created or renewed first when due. `label` names the user in messages.
    [[nodiscard]] SigningCredentials credentials(const RolesAnywhere& config, const std::string& label);
    // One CreateSession now, outside the cache and without notices: validating a configuration.
    [[nodiscard]] Session create(const RolesAnywhere& config, const std::string& label) const;
    // The same, signed by `identity` instead of the configuration's own source (checking a new authority).
    [[nodiscard]] Session create(const RolesAnywhere& config, const std::string& label,
                                 const IdentitySource& identity) const;

    // Starts over for a configuration being added or changed: one CreateSession now, whose session the next requests use.
    // Throws SessionError without a notice; the caller refuses the configuration.
    void establish(const RolesAnywhere& config, const std::string& label);

    // Drops a configuration's session and failures (the key was changed or removed), or all of them.
    void forget(const RolesAnywhere& config);
    void forgetAll();

    [[nodiscard]] std::optional<SessionStatus> statusOf(const RolesAnywhere& config) const;

private:
    struct Entry;
    void tell(const SessionStatus& status, const std::vector<SessionEvent>& events) const;

    Options options_;
    mutable std::mutex mutex_;
    std::condition_variable changed_;
    std::map<std::string, std::shared_ptr<Entry>> entries_;
};

// Where CreateSession is asked: "rolesanywhere.eu-west-1.amazonaws.com".
[[nodiscard]] std::string createSessionHost(const RolesAnywhere& config);

// SES email's configuration as sessions are created for it: the settings file holds everything but the common name of a
// managed certificate, which follows from this node's id.
[[nodiscard]] RolesAnywhere emailRolesAnywhere(RolesAnywhere configured);
inline constexpr auto kEmailLabel = "SES email";

// The process's sessions: curl, the system clock, this node's authority or the configured files, operator alerts.
[[nodiscard]] Sessions& sessions();
// Tests: replaces what sessions() returns (null restores the real one).
void setSessionsForTesting(std::shared_ptr<Sessions> replacement);
[[nodiscard]] bool sessionsReplacedForTesting();

// When a session created at `created` that expires at `expires` is due for renewal.
[[nodiscard]] vl::sigv4::TimePoint renewalDue(vl::sigv4::TimePoint created, vl::sigv4::TimePoint expires);

// Unix time of an RFC 3339 timestamp ("2026-12-22T14:00:00Z", with an optional fraction and a numeric offset).
[[nodiscard]] std::optional<vl::sigv4::TimePoint> parseRfc3339(const std::string& text);

}
