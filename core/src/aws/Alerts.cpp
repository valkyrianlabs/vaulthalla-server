#include "aws/Alerts.hpp"

#include "log/Registry.hpp"
#include "notifications/OperatorNotificationBus.hpp"

#include <fmt/format.h>
#include <vl/sigv4/crypto.hpp>

#include <chrono>
#include <ctime>
#include <string>
#include <utility>

namespace vh::aws {

namespace {

std::string alertDate(const std::optional<vl::sigv4::TimePoint>& t) {
    if (!t) return "an unknown time";
    const auto seconds = std::chrono::system_clock::to_time_t(*t);
    std::tm tm{};
    gmtime_r(&seconds, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M UTC", &tm);
    return buf;
}

std::string escapeHtml(const std::string& text) {
    std::string out;
    for (const char c : text) {
        if (c == '&') out += "&amp;";
        else if (c == '<') out += "&lt;";
        else if (c == '>') out += "&gt;";
        else out += c;
    }
    return out;
}

}

void alertSessionEvent(const SessionStatus& status, const SessionEvent event) {
    std::string key, severity, subject, summary, action;
    switch (event) {
    case SessionEvent::RenewalFailing:
        key = "aws_session_renewal_failing";
        severity = "warning";
        subject = "AWS credentials cannot be renewed for " + status.label;
        summary = fmt::format("{} The current session works until {}.", status.error, alertDate(status.expires));
        action = "Vaulthalla keeps trying. Check the trust anchor, profile and role in AWS IAM Roles Anywhere before the "
                 "session ends.";
        break;
    case SessionEvent::Unavailable:
        key = "aws_session_unavailable";
        severity = "critical";
        subject = "No AWS credentials for " + status.label;
        summary = status.error;
        action = "Everything that uses it is unavailable until AWS issues a session again; nothing was lost. Vaulthalla "
                 "keeps trying. Run `vh health` and see the IAM Roles Anywhere page of the documentation.";
        break;
    case SessionEvent::Recovered:
        log::Registry::cloud()->info("[aws] {} has an AWS session again (until {})", status.label,
                                     alertDate(status.expires));
        return;
    case SessionEvent::CertificateExpiring:
        key = "aws_certificate_expiring";
        severity = "warning";
        subject = "The AWS certificate file of " + status.label + " expires soon";
        summary = fmt::format("The certificate {} signs in to AWS with expires on {}.", status.label,
                              alertDate(status.certificate_expires));
        action = "Replace the certificate and key files; Vaulthalla reads them again for the next session.";
        break;
    }
    if (severity == "critical") log::Registry::cloud()->error("[aws] {}: {}", subject, summary);
    else log::Registry::cloud()->warn("[aws] {}: {}", subject, summary);

    notifications::OperatorNotification n;
    n.eventKey = key;
    n.eventType = "storage";
    n.severity = severity;
    n.recipientGroup = "alerts";
    n.fingerprint = key + ":" + vl::sigv4::sha256Hex(status.label + "\n" + status.role_arn).substr(0, 16);
    n.rendered.subject = "[Vaulthalla] " + subject;
    n.rendered.text = summary + "\n\n" + action + "\n";
    n.rendered.html = "<p>" + escapeHtml(summary) + "</p><p>" + escapeHtml(action) + "</p>";
    n.tags = {{"event_type", "storage"}, {"severity", severity}, {"role_arn", status.role_arn}};
    if (!notifications::OperatorNotificationBus::instance().enqueue(std::move(n)))
        log::Registry::cloud()->warn("[aws] Dropped the alert '{}': the queue is full", subject);
}

}
