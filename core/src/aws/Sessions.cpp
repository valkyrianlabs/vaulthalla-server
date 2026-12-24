#include "aws/Sessions.hpp"

#include "aws/Alerts.hpp"
#include "aws/Identity.hpp"
#include "db/query/device/Device.hpp"
#include "json/Bounded.hpp"
#include "vault/model/APIKey.hpp"

#include <fmt/format.h>
#include <nlohmann/json.hpp>
#include <vl/keykit/secret.hpp>
#include <vl/sigv4/crypto.hpp>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <exception>
#include <utility>

namespace vh::aws {

namespace {

using vl::sigv4::TimePoint;

constexpr std::string_view kRolesAnywhereService = "rolesanywhere";
constexpr std::chrono::seconds kCreateSessionTimeout{20};
constexpr std::chrono::seconds kRenewalFloor{5 * 60};
constexpr std::chrono::seconds kFirstRetry{30};
constexpr std::chrono::seconds kLongestRetry{5 * 60};

std::string createSessionHost(const RolesAnywhere& config) {
    const bool china = config.trust_anchor_arn.starts_with("arn:aws-cn:");
    return "rolesanywhere." + config.sessionRegion() + (china ? ".amazonaws.com.cn" : ".amazonaws.com");
}

// The error code and message of a CreateSession refusal: x-amzn-ErrorType ("AccessDeniedException:http://..."), or the
// body's __type, and the body's message.
std::pair<std::string, std::string> createSessionError(const storage::s3::curl::http::Response& response) {
    std::string code, message;
    const auto j = vh::bounded_json::tryParse(response.body);
    if (j.is_object()) {
        for (const auto* name : {"message", "Message"})
            if (message.empty() && j.contains(name) && j[name].is_string()) message = j[name].get<std::string>();
        for (const auto* name : {"__type", "code"})
            if (code.empty() && j.contains(name) && j[name].is_string()) code = j[name].get<std::string>();
    }
    if (const auto type = response.header("x-amzn-errortype"); type && !type->empty()) code = *type;
    if (const auto colon = code.find(':'); colon != std::string::npos) code.resize(colon);
    if (const auto hash = code.find('#'); hash != std::string::npos) code.erase(0, hash + 1);
    message = redactSignedEcho(std::move(message));
    if (message.size() > 400) message = message.substr(0, 400) + "...";
    return {std::move(code), std::move(message)};
}

// Moves the string member `name` out of `j`; empty when it is missing.
std::string takeText(nlohmann::json& j, const char* name) {
    if (!j.is_object() || !j.contains(name) || !j[name].is_string()) return {};
    return std::move(j[name].get_ref<std::string&>());
}

std::string isoTime(const TimePoint t) {
    const auto seconds = std::chrono::system_clock::to_time_t(t);
    std::tm tm{};
    gmtime_r(&seconds, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S UTC", &tm);
    return buf;
}

}

SigningCredentials::~SigningCredentials() {
    vl::keykit::wipe(value_.secret_key);
    vl::keykit::wipe(value_.session_token);
}

TimePoint renewalDue(const TimePoint created, const TimePoint expires) {
    const auto fifth = (expires - created) / 5;
    return expires - std::max<TimePoint::duration>(kRenewalFloor, fifth);
}

std::optional<TimePoint> parseRfc3339(const std::string& text) {
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0, used = 0;
    if (std::sscanf(text.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d%n", &y, &mo, &d, &h, &mi, &s, &used) != 6) return std::nullopt;
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60) return std::nullopt;
    auto rest = std::string_view(text).substr(static_cast<std::size_t>(used));
    if (rest.starts_with('.')) {
        const auto end = rest.find_first_not_of("0123456789", 1);
        if (end == std::string_view::npos || end == 1) return std::nullopt;
        rest.remove_prefix(end);   // a fraction of a second is dropped: the session ends a moment early here
    }
    int offset = 0;
    if (rest != "Z" && rest != "z") {
        int oh = 0, om = 0;
        if (rest.size() != 6 || (rest[0] != '+' && rest[0] != '-') ||
            std::sscanf(std::string(rest.substr(1)).c_str(), "%2d:%2d", &oh, &om) != 2)
            return std::nullopt;
        offset = (oh * 60 + om) * 60 * (rest[0] == '-' ? -1 : 1);
    }
    std::tm tm{};
    tm.tm_year = y - 1900;
    tm.tm_mon = mo - 1;
    tm.tm_mday = d;
    tm.tm_hour = h;
    tm.tm_min = mi;
    tm.tm_sec = s;
    return std::chrono::system_clock::from_time_t(timegm(&tm) - offset);
}

struct Sessions::Entry {
    std::string label, role_arn;
    CertificateSource source{};
    std::optional<Session> session{};
    bool refreshing{};
    unsigned int failures{};
    TimePoint next_attempt{};
    std::optional<TimePoint> failing_since{};
    std::optional<SessionError> error{};
    bool told_unavailable{};
    std::optional<TimePoint> told_certificate{};   // the expiry of the certificate the operator was warned about

    [[nodiscard]] SessionStatus status(const TimePoint now) const {
        SessionStatus out{.label = label, .role_arn = role_arn, .source = source, .certificate_expires = std::nullopt,
                          .expires = std::nullopt, .failing_since = failing_since, .error = {}, .usable = false};
        if (session) {
            out.expires = session->expires;
            out.usable = now < session->expires;
            if (source == CertificateSource::Files) out.certificate_expires = session->certificate_expires;
        }
        if (error) out.error = error->what();
        return out;
    }
};

Sessions::Sessions(Options options) : options_(std::move(options)) {}

Session Sessions::create(const RolesAnywhere& config, const std::string& label) const {
    return create(config, label, options_.identity);
}

Session Sessions::create(const RolesAnywhere& config, const std::string& label, const IdentitySource& source) const {
    const auto refuse = [&](const SessionError::Kind kind, const std::string& code, const std::string& why) {
        return SessionError(kind, code, "no AWS session for " + label + ": " + why);
    };
    if (const auto problem = problemWith(config)) throw refuse(SessionError::Kind::Certificate, "", *problem);

    const auto now = options_.now();
    const auto identity = [&] {
        try {
            return source(config, now);
        } catch (const std::exception& e) {
            throw refuse(SessionError::Kind::Certificate, "", e.what());
        }
    }();
    if (now > identity.notAfter())
        throw refuse(SessionError::Kind::Certificate, "", "the certificate expired on " + isoTime(identity.notAfter()));
    if (now < identity.notBefore())
        throw refuse(SessionError::Kind::Certificate, "",
                     "the certificate is not valid before " + isoTime(identity.notBefore()) +
                         "; check this server's clock");

    nlohmann::json body{{"profileArn", config.profile_arn},
                        {"roleArn", config.role_arn},
                        {"trustAnchorArn", config.trust_anchor_arn}};
    if (config.duration_seconds) body["durationSeconds"] = *config.duration_seconds;

    storage::s3::curl::http::Request request;
    request.method = "POST";
    request.body = body.dump();
    request.timeout = kCreateSessionTimeout;
    request.max_response_bytes = 1024 * 1024;
    const auto host = createSessionHost(config);
    const vl::sigv4::Request toSign{.method = request.method,
                                    .host = host,
                                    .path = "/sessions",
                                    .query = {},
                                    .headers = {{"content-type", "application/json"}},
                                    .payload_hash = vl::sigv4::sha256Hex(request.body)};
    const auto signedRequest =
        vl::sigv4::x509::sign(toSign, identity, config.sessionRegion(), kRolesAnywhereService, now);
    request.url = "https://" + host + signedRequest.encoded_path;
    for (const auto& [name, value] : signedRequest.headers)
        if (name != "host") request.headers.emplace_back(name, value);

    auto response = options_.transport(request);
    if (!response.transport_ok)
        throw refuse(SessionError::Kind::Unreachable, "Transport",
                     "IAM Roles Anywhere could not be reached at " + host + " (" + response.transport_error + ")");
    if (response.status / 100 != 2) {
        const auto [code, message] = createSessionError(response);
        throw refuse(SessionError::Kind::Refused, code,
                     fmt::format("AWS IAM Roles Anywhere answered HTTP {}{}{}", response.status,
                                 code.empty() ? "" : " " + code, message.empty() ? "" : ": " + message));
    }

    auto answer = vh::bounded_json::tryParse(response.body);
    vl::keykit::wipe(response.body);
    vl::sigv4::Credentials credentials;
    std::string expiration;
    if (answer.is_object() && answer.contains("credentialSet") && answer["credentialSet"].is_array() &&
        !answer["credentialSet"].empty() && answer["credentialSet"][0].is_object() &&
        answer["credentialSet"][0].contains("credentials")) {
        auto& c = answer["credentialSet"][0]["credentials"];
        credentials.access_key = takeText(c, "accessKeyId");
        credentials.secret_key = takeText(c, "secretAccessKey");
        credentials.session_token = takeText(c, "sessionToken");
        expiration = takeText(c, "expiration");
    }
    SigningCredentials held(std::move(credentials));
    const auto expires = parseRfc3339(expiration);
    // Without a session token the requests would be signed as if by an access key.
    if (held.get().access_key.empty() || held.get().secret_key.empty() || held.get().session_token.empty() || !expires)
        throw refuse(SessionError::Kind::Refused, "", "AWS IAM Roles Anywhere answered without usable credentials");
    if (*expires <= now)
        throw refuse(SessionError::Kind::Refused, "",
                     "the session AWS issued has already expired; check this server's clock");
    return {.credentials = std::move(held), .created = now, .expires = *expires,
            .certificate_expires = identity.notAfter()};
}

void Sessions::tell(const SessionStatus& status, const std::vector<SessionEvent>& events) const {
    if (options_.notify)
        for (const auto event : events) options_.notify(status, event);
}

SigningCredentials Sessions::credentials(const RolesAnywhere& config, const std::string& label) {
    std::unique_lock lock(mutex_);
    auto& slot = entries_[config.cacheKey()];
    if (!slot) slot = std::make_shared<Entry>();
    const auto entry = slot;   // stays valid when the configuration is forgotten meanwhile
    entry->label = label;
    entry->role_arn = config.role_arn;
    entry->source = config.source;
    const auto current = [&] { return SigningCredentials(entry->session->credentials.get()); };

    for (;;) {
        const auto now = options_.now();
        const bool usable = entry->session && now < entry->session->expires;
        if (usable && now < renewalDue(entry->session->created, entry->session->expires)) return current();
        if (entry->refreshing) {
            if (usable) return current();
            changed_.wait(lock);
            continue;
        }
        if (entry->error && now < entry->next_attempt) {
            if (usable) return current();
            const auto error = *entry->error;
            std::vector<SessionEvent> events;
            if (!std::exchange(entry->told_unavailable, true)) events.push_back(SessionEvent::Unavailable);
            const auto status = entry->status(now);
            lock.unlock();
            tell(status, events);
            throw error;
        }

        entry->refreshing = true;
        lock.unlock();
        std::optional<Session> created;
        std::optional<SessionError> failed;
        try {
            created.emplace(create(config, label));
        } catch (const SessionError& e) {
            failed.emplace(e);
        } catch (const std::exception& e) {
            failed.emplace(SessionError::Kind::Certificate, "", "no AWS session for " + label + ": " + e.what());
        }
        lock.lock();
        entry->refreshing = false;
        const auto at = options_.now();
        std::vector<SessionEvent> events;
        if (created) {
            if (entry->failing_since) events.push_back(SessionEvent::Recovered);
            const auto certificate = created->certificate_expires;
            if (config.source == CertificateSource::Files && certificate - at < kCertificateWarning &&
                entry->told_certificate != certificate) {
                entry->told_certificate = certificate;
                events.push_back(SessionEvent::CertificateExpiring);
            }
            entry->session.reset();
            entry->session.emplace(std::move(*created));
            entry->failures = 0;
            entry->failing_since.reset();
            entry->error.reset();
            entry->told_unavailable = false;
        } else {
            const bool still = entry->session && at < entry->session->expires;
            if (still && !entry->failing_since) events.push_back(SessionEvent::RenewalFailing);
            if (!still && !std::exchange(entry->told_unavailable, true)) events.push_back(SessionEvent::Unavailable);
            if (!entry->failing_since) entry->failing_since = at;
            entry->error.reset();
            entry->error.emplace(*failed);
            const auto wait = kFirstRetry * (1U << std::min(entry->failures, 4U));
            entry->next_attempt = at + std::min<std::chrono::seconds>(wait, kLongestRetry);
            ++entry->failures;
        }
        changed_.notify_all();
        const auto status = entry->status(at);
        lock.unlock();
        tell(status, events);
        lock.lock();
    }
}

void Sessions::establish(const RolesAnywhere& config, const std::string& label) {
    auto session = create(config, label);
    const auto entry = std::make_shared<Entry>();
    entry->label = label;
    entry->role_arn = config.role_arn;
    entry->source = config.source;
    entry->session.emplace(std::move(session));
    std::scoped_lock lock(mutex_);
    entries_.insert_or_assign(config.cacheKey(), entry);
}

void Sessions::forget(const RolesAnywhere& config) {
    std::scoped_lock lock(mutex_);
    entries_.erase(config.cacheKey());
}

void Sessions::forgetAll() {
    std::scoped_lock lock(mutex_);
    entries_.clear();
}

std::optional<SessionStatus> Sessions::statusOf(const RolesAnywhere& config) const {
    std::scoped_lock lock(mutex_);
    const auto it = entries_.find(config.cacheKey());
    if (it == entries_.end()) return std::nullopt;
    return it->second->status(options_.now());
}

namespace {

std::mutex sessionsOverrideMutex;
std::shared_ptr<Sessions> sessionsOverride;

}

Sessions& sessions() {
    {
        std::scoped_lock lock(sessionsOverrideMutex);
        if (sessionsOverride) return *sessionsOverride;
    }
    static Sessions real({.transport = [](const storage::s3::curl::http::Request& r) {
                              return storage::s3::curl::http::perform(r);
                          },
                          .now = [] { return vl::sigv4::Clock::now(); },
                          .identity = &loadIdentity,
                          .notify = &alertSessionEvent});
    return real;
}

void setSessionsForTesting(std::shared_ptr<Sessions> replacement) {
    std::scoped_lock lock(sessionsOverrideMutex);
    sessionsOverride = std::move(replacement);
}

bool sessionsReplacedForTesting() {
    std::scoped_lock lock(sessionsOverrideMutex);
    return sessionsOverride != nullptr;
}

RolesAnywhere emailRolesAnywhere(RolesAnywhere configured) {
    configured.subject = configured.source == CertificateSource::Managed
                             ? subjectForEmail(db::query::device::Devices::nodeId())
                             : std::string{};
    return configured;
}

SigningCredentials credentialsFor(const vault::model::APIKey& key) {
    if (key.auth == AuthMode::RolesAnywhere) {
        if (!key.roles_anywhere)
            throw SessionError(SessionError::Kind::Certificate, "",
                               "API key '" + key.name + "' has no IAM Roles Anywhere configuration");
        return sessions().credentials(*key.roles_anywhere, "API key '" + key.name + "'");
    }
    return SigningCredentials({.access_key = key.access_key, .secret_key = key.secret_access_key, .session_token = {}});
}

void requireCredentials(const vault::model::APIKey& key) {
    if (key.auth == AuthMode::RolesAnywhere) (void)credentialsFor(key);
}

}
