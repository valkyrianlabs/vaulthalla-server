#pragma once

// IAM Roles Anywhere without AWS: an aws::Sessions with a fake clock, a fake CreateSession and certificates from an
// in-memory authority, installed as the process's sessions() while it lives.

#include "aws/Sessions.hpp"
#include "vault/model/APIKey.hpp"

#include <nlohmann/json.hpp>
#include <vl/sigv4/authority.hpp>

#include <atomic>
#include <chrono>
#include <ctime>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace vh::test::aws_sessions {

namespace http = storage::s3::curl::http;
using vl::sigv4::TimePoint;

inline aws::RolesAnywhere config(const std::string& role = "archive") {
    return {.trust_anchor_arn = "arn:aws:rolesanywhere:us-east-2:111122223333:trust-anchor/"
                                "11111111-2222-3333-4444-555555555555",
            .profile_arn = "arn:aws:rolesanywhere:us-east-2:111122223333:profile/11111111-2222-3333-4444-666666666666",
            .role_arn = "arn:aws:iam::111122223333:role/" + role,
            .subject = "vaulthalla-0123456789abcdef0123456789abcdef"};
}

inline std::string rfc3339(const TimePoint t) {
    const auto seconds = std::chrono::system_clock::to_time_t(t);
    std::tm tm{};
    gmtime_r(&seconds, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

// Certificates like a node's authority issues; `life` is how long each is valid.
class Certificates {
public:
    explicit Certificates(const TimePoint now) {
        auto made = vl::sigv4::x509::Authority::create(
            {.common_name = "test authority", .not_before = now - std::chrono::hours(24 * 365),
             .not_after = now + std::chrono::hours(24 * 365)});
        authority_ = std::make_unique<vl::sigv4::x509::Authority>(std::move(made.value()));
    }
    [[nodiscard]] vl::sigv4::x509::Identity issue(const std::string& subject, const TimePoint now,
                                                  const std::chrono::seconds life = std::chrono::hours(1)) const {
        return std::move(authority_->issue({.common_name = subject, .not_before = now - std::chrono::minutes(5),
                                            .not_after = now + life}).value());
    }
    [[nodiscard]] const vl::sigv4::x509::Authority& authority() const { return *authority_; }

private:
    std::unique_ptr<vl::sigv4::x509::Authority> authority_;
};

class Fake {
public:
    // The credentials of the n-th session (from 1).
    static std::string accessKey(const int n) { return "ASIASESSION" + std::to_string(n); }
    static std::string secretKey(const int n) { return "session-secret-key-" + std::to_string(n); }
    static std::string token(const int n) { return "session+token/value==" + std::to_string(n); }

    explicit Fake(const TimePoint start = vl::sigv4::Clock::now(), const bool install = true)
        : now(start), certificates(start), installed_(install) {
        sessions = std::make_shared<aws::Sessions>(aws::Sessions::Options{
            .transport = [this](const http::Request& r) { return answer(r); },
            .now = [this] { return now.load(); },
            .identity = [this](const aws::RolesAnywhere& c, const TimePoint at) {
                if (identity) return identity(c, at);
                return certificates.issue(c.subject.empty() ? "file" : c.subject, at, certificate_life);
            },
            .notify = [this](const aws::SessionStatus& status, const aws::SessionEvent event) {
                std::scoped_lock lock(mutex_);
                events.emplace_back(event, status);
            }});
        if (installed_) aws::setSessionsForTesting(sessions);
    }
    ~Fake() {
        if (installed_) aws::setSessionsForTesting(nullptr);
    }
    Fake(const Fake&) = delete;
    Fake& operator=(const Fake&) = delete;

    static http::Response refuse(const long status, const std::string& type, const std::string& message) {
        http::Response r;
        r.status = status;
        r.headers = {{"x-amzn-errortype", type + ":http://internal.amazon.com/"}};
        r.body = nlohmann::json{{"message", message}}.dump();
        return r;
    }

    std::atomic<TimePoint> now;
    std::chrono::seconds life{3600};
    std::chrono::seconds certificate_life{3600};
    std::function<http::Response(const http::Request&)> handler;   // instead of issuing a session
    aws::Sessions::IdentitySource identity;                         // instead of `certificates`
    std::vector<http::Request> requests;
    std::vector<std::pair<aws::SessionEvent, aws::SessionStatus>> events;
    std::atomic<int> issued{0};
    Certificates certificates;
    std::shared_ptr<aws::Sessions> sessions;

private:
    http::Response answer(const http::Request& r) {
        {
            std::scoped_lock lock(mutex_);
            requests.push_back(r);
        }
        if (handler) return handler(r);
        const int n = ++issued;
        http::Response out;
        out.status = 201;
        out.body = nlohmann::json{{"credentialSet",
                                   {{{"credentials",
                                      {{"accessKeyId", accessKey(n)}, {"secretAccessKey", secretKey(n)},
                                       {"sessionToken", token(n)}, {"expiration", rfc3339(now.load() + life)}}}}}}}
                       .dump();
        return out;
    }

    std::mutex mutex_;
    bool installed_;
};

inline std::shared_ptr<vault::model::APIKey> rolesAnywhereKey(const std::string& endpoint) {
    auto key = std::make_shared<vault::model::APIKey>(7, "archive", vault::model::S3Provider::AWS, "", "", "us-east-2",
                                                      endpoint);
    key->auth = aws::AuthMode::RolesAnywhere;
    key->roles_anywhere = config();
    return key;
}

}
