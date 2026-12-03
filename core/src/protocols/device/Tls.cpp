#include "protocols/device/Tls.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <array>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace vh::protocols::device::tls {

// Named, not anonymous: the unity build joins this file with others.
namespace tls_detail {

// OpenSSL 3.5's own default list, which already puts the hybrid group first; set explicitly so a system openssl.cnf
// that names other groups doesn't decide it. `*` sends a key share, `/` separates tuples of equal preference, `?`
// skips a group the runtime lacks.
constexpr std::string_view kTupleList =
    "?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072";
// The same order without that syntax (a runtime that has the group from a provider but an older parser).
constexpr std::string_view kPlainList = "X25519MLKEM768:X25519:secp256r1:X448:secp384r1:secp521r1:ffdhe2048:ffdhe3072";
constexpr std::array<std::string_view, 2> kLists{kTupleList, kPlainList};

// Sets a group list, leaving nothing on this thread's OpenSSL error queue (asio reads it after every operation).
bool setGroups(SSL_CTX* ctx, const std::string_view list) {
    const std::string text(list);
    ERR_set_mark();
    const bool ok = SSL_CTX_set1_groups_list(ctx, text.c_str()) == 1;
    ERR_pop_to_mark();
    return ok;
}

bool probe(const std::string_view group) {
    const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> scratch(SSL_CTX_new(TLS_method()), &SSL_CTX_free);
    if (!scratch) {
        ERR_clear_error();
        return false;
    }
    return setGroups(scratch.get(), group);
}

std::mutex devicesMutex;
std::map<uint32_t, std::string> devices;

}

std::span<const std::string_view> preferredGroupLists() noexcept { return tls_detail::kLists; }

std::optional<std::string_view> choose(const std::function<bool(std::string_view)>& offers,
                                       const std::function<bool(std::string_view)>& set) {
    if (!offers(kHybridGroup)) return std::nullopt;
    for (const auto list : preferredGroupLists())
        if (set(list)) return list;
    return std::nullopt;
}

bool hybridAvailable() {
    static const bool available = tls_detail::probe(kHybridGroup);
    return available;
}

bool preferHybridGroups(SSL_CTX* ctx) {
    if (!ctx) return false;
    return choose([](std::string_view) { return hybridAvailable(); },
                  [ctx](const std::string_view list) { return tls_detail::setGroups(ctx, list); })
        .has_value();
}

std::optional<std::string> negotiatedGroup(SSL* ssl) {
    if (!ssl) return std::nullopt;
    const int id = static_cast<int>(SSL_get_negotiated_group(ssl));
    if (id <= 0) return std::nullopt;
    const char* name = SSL_group_to_name(ssl, id);
    if (!name || !*name) return std::nullopt;
    return std::string(name);
}

void noteDeviceGroup(const uint32_t deviceRowId, const std::string& group) {
    std::scoped_lock lock(tls_detail::devicesMutex);
    tls_detail::devices[deviceRowId] = group;
}

std::optional<std::string> deviceGroup(const uint32_t deviceRowId) {
    std::scoped_lock lock(tls_detail::devicesMutex);
    const auto it = tls_detail::devices.find(deviceRowId);
    if (it == tls_detail::devices.end()) return std::nullopt;
    return it->second;
}

void clearDeviceGroupsForTesting() {
    std::scoped_lock lock(tls_detail::devicesMutex);
    tls_detail::devices.clear();
}

}
