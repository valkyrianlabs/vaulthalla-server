#pragma once

#include "aws/Authority.hpp"
#include "aws/Sessions.hpp"

#include <optional>
#include <string>
#include <vector>

// Everything on this node that signs AWS requests with its own credentials, and how it is doing.
namespace vh::aws {

struct Configured {
    std::string label;   // "API key 'archive'", "SES email"
    RolesAnywhere config;
};
// The Roles Anywhere configurations of API keys and SES email.
[[nodiscard]] std::vector<Configured> configured();

struct Overview {
    std::vector<SessionStatus> failing{};   // the last attempt to get a session failed
    struct File {
        std::string label, path;
        vl::sigv4::TimePoint expires;
    };
    std::vector<File> files{};                // certificate files that could be read
    std::optional<authority::Info> authority{};   // only while a configuration uses it
    struct AccessKey {
        std::string label;     // "API key 'old'", "SES email"
        std::string convert;   // the command that starts the conversion
    };
    std::vector<AccessKey> access_keys{};     // AWS access keys still in use
    vl::sigv4::TimePoint now{};
};
[[nodiscard]] Overview overview();

// An authority with less than this left is worth replacing now.
inline constexpr std::chrono::days kAuthorityWarning{90};

}
