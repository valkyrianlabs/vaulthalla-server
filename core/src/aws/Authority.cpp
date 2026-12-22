#include "aws/Authority.hpp"

#include "crypto/SecretBytes.hpp"
#include "crypto/secrets/Versioned.hpp"
#include "db/query/aws/Authority.hpp"
#include "db/query/device/Device.hpp"
#include "log/Registry.hpp"

#include <vl/sigv4/authority.hpp>

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <string>
#include <utility>

namespace vh::aws::authority {

namespace {

using vl::sigv4::TimePoint;
using Query = db::query::aws::Authority;
namespace x509 = vl::sigv4::x509;
namespace vs = crypto::secrets::versioned;

constexpr std::chrono::hours kAuthorityBackdate{1};
constexpr std::chrono::days kAuthorityLife{3652};   // ten years
constexpr std::chrono::minutes kLeafBackdate{5};
constexpr std::chrono::hours kLeafLife{1};

std::int64_t unixSeconds(const TimePoint t) { return std::chrono::system_clock::to_time_t(t); }

Info infoOf(const Query::Row& row) {
    return {.state = row.state == "next" ? State::Next : State::Active,
            .certificate_pem = row.certificate_pem,
            .fingerprint = row.fingerprint,
            .common_name = row.common_name,
            .not_before = std::chrono::system_clock::from_time_t(row.not_before),
            .not_after = std::chrono::system_clock::from_time_t(row.not_after)};
}

// Creates, seals and stores the authority of `state`; whoever stores first wins, and everyone reads what is stored.
Query::Row createRow(const State state, const TimePoint now) {
    const auto name = "Vaulthalla AWS " + db::query::device::Devices::nodeId();
    auto made = x509::Authority::create(
        {.common_name = name.substr(0, 64), .not_before = now - kAuthorityBackdate, .not_after = now + kAuthorityLife});
    if (!made) throw std::runtime_error("the AWS certificate authority could not be created: " + made.error().message);
    {
        const vs::Writer writer(vs::Slot::ApiKeyMaster);
        auto pem = made->privateKeyPem();
        const crypto::WipedKeyCopy key(crypto::viewBytes(pem));
        vl::keykit::wipe(pem);
        auto sealed = writer.wrap(key.bytes);
        const Query::Row row{.state = std::string(to_string(state)),
                             .common_name = name.substr(0, 64),
                             .certificate_pem = made->certificatePem(),
                             .fingerprint = made->sha256Fingerprint(),
                             .not_before = unixSeconds(made->notBefore()),
                             .not_after = unixSeconds(made->notAfter()),
                             .encrypted_private_key = std::move(sealed.ciphertext),
                             .private_key_iv = std::move(sealed.iv),
                             .master_version = sealed.master_version};
        if (Query::insert(row))
            log::Registry::audit()->info("[aws] Created the {} AWS certificate authority (SHA-256 {})", row.state,
                                         row.fingerprint);
    }
    auto stored = Query::find(std::string(to_string(state)));
    if (!stored) throw std::runtime_error("the AWS certificate authority could not be stored");
    return std::move(*stored);
}

Query::Row requireRow(const State state, const TimePoint now) {
    if (auto row = Query::find(std::string(to_string(state)))) return std::move(*row);
    if (state == State::Next) throw std::runtime_error("no new AWS certificate authority is waiting to be confirmed");
    return createRow(state, now);
}

}

std::string_view to_string(const State state) noexcept { return state == State::Next ? "next" : "active"; }

std::optional<Info> find(const State state) {
    const auto row = Query::find(std::string(to_string(state)));
    if (!row) return std::nullopt;
    return infoOf(*row);
}

Info ensure(const TimePoint now) { return infoOf(requireRow(State::Active, now)); }

x509::Identity issue(const State from, const std::string& subject, const TimePoint now) {
    const auto row = requireRow(from, now);
    if (now >= std::chrono::system_clock::from_time_t(row.not_after))
        throw std::runtime_error("this server's AWS certificate authority has expired; replace it with "
                                 "vh aws authority rotate");
    const crypto::WipedKeyCopy key(
        vs::unwrap(vs::Slot::ApiKeyMaster, row.encrypted_private_key, row.private_key_iv, row.master_version));
    const auto loaded = x509::Authority::load(
        row.certificate_pem, {reinterpret_cast<const char*>(key.bytes.data()), key.bytes.size()});
    if (!loaded) throw std::runtime_error("this server's AWS certificate authority is unusable: " + loaded.error().message);
    auto identity = loaded->issue({.common_name = subject,
                                   .not_before = std::max(now - kLeafBackdate, loaded->notBefore()),
                                   .not_after = std::min(now + kLeafLife, loaded->notAfter())});
    if (!identity)
        throw std::runtime_error("this server's AWS certificate authority could not issue a certificate: " +
                                 identity.error().message);
    return std::move(*identity);
}

Info stage(const TimePoint now) {
    if (auto info = find(State::Next)) return std::move(*info);
    return infoOf(createRow(State::Next, now));
}

bool promote() { return Query::promote(); }

bool discard() { return Query::remove("next"); }

void remove() {
    Query::remove("next");
    Query::remove("active");
}

}
