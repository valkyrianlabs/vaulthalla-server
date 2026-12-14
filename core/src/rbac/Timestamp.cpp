#include "rbac/Timestamp.hpp"

#include <cctype>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace vh::rbac {

std::time_t parseTimestamp(const std::string& text) {
    if (text.size() < 19) throw std::runtime_error("Failed to parse timestamp: " + text);

    std::string normalized = text;
    if (normalized[10] == 'T') normalized[10] = ' ';

    std::tm tm = {};
    std::istringstream ss(normalized.substr(0, 19)); // "YYYY-MM-DD HH:MM:SS"
    ss >> std::get_time(&tm, "%Y-%m-%d %H:%M:%S");
    if (ss.fail()) throw std::runtime_error("Failed to parse timestamp: " + text);

    const std::time_t ts = timegm(&tm);
    size_t pos = 19;

    if (pos < normalized.size() && normalized[pos] == '.') {
        ++pos;
        while (pos < normalized.size() && std::isdigit(static_cast<unsigned char>(normalized[pos]))) ++pos;
    }

    if (pos < normalized.size() && normalized[pos] == 'Z') return ts;
    if (pos >= normalized.size() || (normalized[pos] != '+' && normalized[pos] != '-')) return ts;

    const char sign = normalized[pos++];
    if (pos + 2 > normalized.size() ||
        !std::isdigit(static_cast<unsigned char>(normalized[pos])) ||
        !std::isdigit(static_cast<unsigned char>(normalized[pos + 1]))) {
        throw std::runtime_error("Failed to parse timestamp timezone: " + text);
    }

    int offsetSeconds = ((normalized[pos] - '0') * 10 + (normalized[pos + 1] - '0')) * 3600;
    pos += 2;

    if (pos < normalized.size() && normalized[pos] == ':') ++pos;
    if (pos + 2 <= normalized.size() &&
        std::isdigit(static_cast<unsigned char>(normalized[pos])) &&
        std::isdigit(static_cast<unsigned char>(normalized[pos + 1]))) {
        offsetSeconds += ((normalized[pos] - '0') * 10 + (normalized[pos + 1] - '0')) * 60;
    }

    return sign == '+' ? ts - offsetSeconds : ts + offsetSeconds;
}

std::string formatTimestamp(const std::time_t ts) {
    // gmtime_r: std::gmtime returns the process's one shared buffer, which another thread's call may overwrite
    // before put_time reads it.
    std::tm tm{};
    if (!gmtime_r(&ts, &tm)) throw std::runtime_error("Failed to format timestamp: " + std::to_string(ts));
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ"); // ISO 8601 UTC
    return oss.str();
}

}
