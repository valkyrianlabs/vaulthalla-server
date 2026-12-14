#include "ops/Devices.hpp"

#include "audit/Trail.hpp"
#include "auth/stepup/StepUp.hpp"
#include "db/query/device/ApprovalKey.hpp"
#include "db/query/device/BackupGrant.hpp"
#include "ops/BackupGrants.hpp"

#include "config/Registry.hpp"
#include "db/query/device/Device.hpp"
#include "db/query/peer/Peer.hpp"
#include "device/Crypto.hpp"
#include "device/Peer.hpp"
#include "device/ServerIdentity.hpp"
#include "identities/Manager.hpp"
#include "rbac/identities/User.hpp"
#include "log/Registry.hpp"
#include "ops/Config.hpp"
#include "protocols/device/Service.hpp"
#include "protocols/device/Tls.hpp"
#include "protocols/ws/Session.hpp"
#include "runtime/Manager.hpp"

#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <memory>
#include <optional>
#include <string>

namespace vh::ops::devices {

namespace {

using vh::device::Pairing;
using vh::device::PairingClock;
using Devices = db::query::device::Devices;

constexpr int64_t kRotationClockSkewSeconds = 300;

Pairing& pairing() { return Pairing::instance(); }

// A person signed in: any account that may sign in can pair devices to itself (D3).
void requireUser(const Actor& actor) {
    requireActor(actor);
    if (actor->systemOnly() || !actor->authorizing()) throw Denied("this account cannot pair devices");
}

void requireSuperAdmin(const Actor& actor, const std::string& what) {
    requireActor(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may " + what);
}

// A person where the call comes from: the host socket, the web console, or a full-access device connected directly;
// never an agent (MCP, `vh mcp`, a scoped device) or a device paired or connected through the relay. Empty when the
// channel may; else why not.
std::string notAPersonHere() {
    const auto* scope = auth::stepup::Scope::current();
    if (!scope) return {};  // the daemon's own callers and tests (ops/Actor.hpp)
    switch (scope->channel()) {
        case auth::stepup::Channel::Host:
        case auth::stepup::Channel::Web: return {};
        case auth::stepup::Channel::Agent: return "an agent or a device with limited access";
        case auth::stepup::Channel::Device: {
            const auto& session = scope->session();
            const auto& device = session ? session->devicePeer() : nullptr;
            if (!device || device->scoped() || device->readOnly())
                return "a device with limited access or one connected through Vaulthalla Cloud";
            return {};
        }
    }
    return "an unknown caller";
}

// Pairing a device into another account (D3 has no device permission, and no admin permission governs other people's
// devices: listing and revoking every user's device is the super admin's): a super admin, as a person.
void requirePairForOthers(const Actor& actor) {
    requireUser(actor);
    if (!actor->isSuperAdmin()) throw Denied("only super admins may pair a device into another account");
    if (const auto why = notAPersonHere(); !why.empty())
        throw Refused("device_scope", "pairing a device into another account is a person's decision: " + why +
                                          " can't do it");
}

// The account a device is paired into on someone else's behalf: an account that can sign in.
std::shared_ptr<rbac::identities::User> pairingTarget(const uint32_t userId) {
    auto user = identities::manager().user(userId);
    if (!user) throw NotFound("no account " + std::to_string(userId));
    if (user->systemOnly() || !user->authorizing())
        throw Invalid("account " + user->name() + " can't sign in, so no device can act as it");
    return user;
}

std::string lower(std::string s) {
    std::ranges::transform(s, s.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

bool allHex(const std::string& s) {
    return !s.empty() && std::ranges::all_of(s, [](const unsigned char c) { return std::isxdigit(c) != 0; });
}

bool allDigits(const std::string& s) {
    return !s.empty() && s.size() <= 9 && std::ranges::all_of(s, [](const unsigned char c) { return std::isdigit(c) != 0; });
}

std::string nodeName() {
    std::array<char, 256> host{};
    if (::gethostname(host.data(), host.size() - 1) != 0) return "vaulthalla";
    return host.data();
}

std::string shortId(const std::string& deviceId) { return deviceId.substr(0, 16); }

// Scoped devices: read < write < destructive (no limit beyond the account's own).
int deviceScopeRank(const std::string& scope) {
    if (scope == "read") return 1;
    if (scope == "write") return 2;
    if (scope == "destructive") return 3;
    return 0;
}

std::string validDeviceScope(const std::string& scope) {
    if (deviceScopeRank(scope) == 0) throw Invalid("a device scope is read, write or destructive");
    return scope;
}

// The row a caller names, visible to them: their own devices, or any for a super admin. Anything else is
// "not found" (no oracle for other users' devices).
Device resolve(const Actor& actor, const Ref& ref) {
    const auto text = lower(ref);
    std::optional<Device> row;
    if (text.size() == 64 && allHex(text)) row = Devices::byCurrentSpki(text);
    else if (allDigits(text)) row = Devices::byId(static_cast<uint32_t>(std::strtoul(text.c_str(), nullptr, 10)));
    else if (text.size() >= 8 && text.size() < 64 && allHex(text)) {
        const auto candidates = actor->isSuperAdmin() ? Devices::listAll() : Devices::listForUser(actor->id);
        for (const auto& d : candidates) {
            if (!d.spki_sha256.starts_with(text)) continue;
            if (row) throw Invalid("'" + ref + "' matches more than one device; give more of its id");
            row = d;
        }
    } else {
        throw Invalid("name a device by its id (64 hex digits, or at least the first 8) or its number");
    }
    if (!row || (row->user_id != actor->id && !actor->isSuperAdmin()))
        throw NotFound("no device '" + ref + "'");
    return *row;
}

std::string validPlatform(const std::string& platform) {
    const bool ok = !platform.empty() && platform.size() <= 32 &&
                    std::ranges::all_of(platform, [](const unsigned char c) {
                        return std::isalnum(c) != 0 || c == ' ' || c == '.' || c == '_' || c == '-';
                    });
    if (!ok) throw Invalid("platform must be 1-32 letters, digits, spaces, dots, dashes or underscores");
    return platform;
}

std::string validAppVersion(const std::string& version) {
    const bool ok = version.size() <= 64 &&
                    std::ranges::all_of(version, [](const unsigned char c) { return c >= 0x20 && c < 0x7f; });
    if (!ok) throw Invalid("app_version must be at most 64 printable ASCII characters");
    return version;
}

std::string validName(const std::string& name) {
    const auto normalized = vh::device::normalizeDeviceName(name);
    if (!normalized) throw Invalid("a device name is 1-64 characters without control characters");
    return *normalized;
}

// An approval key as a device sends it (base64 SPKI DER): a P-256 key that isn't the connection's own key and that no
// device here has or had (as its key or approval key).
vh::device::crypto::PublicKey validApprovalKey(const std::vector<uint8_t>& der, const vh::device::Peer& peer) {
    auto key = vh::device::crypto::p256KeyFromSpki(der);
    if (!key)
        throw Invalid("approval_key must be a P-256 SubjectPublicKeyInfo (91 bytes of DER, an uncompressed point), "
                      "in standard base64");
    if (key->spkiSha256 == peer.spki) throw Invalid("the approval key must be a second key, not the connection's");
    if (db::query::device::ApprovalKeys::known(vh::device::crypto::toHex(key->spkiSha256)))
        throw Conflict("this approval key is already known to this node; use a new key");
    return *key;
}

std::shared_ptr<const vh::device::ServerIdentity> serverIdentityOrThrow() {
    auto identity = vh::device::currentServerIdentity();
    if (!identity) throw std::runtime_error("the device listener has no server identity yet");
    return identity;
}

}

// ---- pairing, owner side

bool mayPairForOthers(const Actor& actor) {
    return actor && !actor->systemOnly() && actor->authorizing() && actor->isSuperAdmin() && notAPersonHere().empty();
}

vh::device::PairingWindow openWindow(const Actor& actor, const std::optional<uint32_t> forUser) {
    requireUser(actor);
    if (!forUser || *forUser == actor->id) {
        const auto window = pairing().open(actor->id, PairingClock::now());
        log::Registry::audit()->info("[ops::devices] {} opened a pairing window (until {})", actor->name(),
                                     window.expires_at);
        return window;
    }
    requirePairForOthers(actor);
    const auto target = pairingTarget(*forUser);
    const auto window = pairing().open(target->id, PairingClock::now(), vh::device::WindowKind::Device, actor->id);
    vh::audit::record({.action = "device.pairing.open", .actor_id = actor->id, .actor = actor->name(),
                       .details = {{"user_id", target->id}, {"user", target->name()},
                                   {"expires_at", static_cast<int64_t>(window.expires_at)}}},
                      "[ops::devices] " + actor->name() + " opened a pairing window for " + target->name());
    return window;
}

bool closeWindow(const Actor& actor, const bool any) {
    requireUser(actor);
    if (any) requireSuperAdmin(actor, "close another user's pairing window");
    const bool closed = pairing().close(actor->id, any, PairingClock::now());
    if (closed) log::Registry::audit()->info("[ops::devices] {} closed the pairing window", actor->name());
    return closed;
}

PendingList pending(const Actor& actor) {
    requireUser(actor);
    const auto now = PairingClock::now();
    PendingList out;
    if (const auto window = pairing().window(now);
        window && window->opened_by == actor->id && window->kind == vh::device::WindowKind::Device)
        out.window = window;
    out.requests = pairing().pending(actor->id, now);
    return out;
}

Device approve(const Actor& actor, const std::string& requestId, const std::string& code,
               const std::optional<std::string>& scope, const std::optional<uint32_t> forUser) {
    requireUser(actor);
    if (scope) (void)validDeviceScope(*scope);
    // #359: device.trust, bound to this request, the key it pairs and the code the person chose (digested: the audit
    // trail never holds codes). Checked (a wrong code still denies) before the request is held for the approval.
    const auto check = pairing().checkApproval(actor->id, requestId, code, PairingClock::now());
    // Another account's device: the approval names that account, and the approver may still pair for others now.
    const bool forOther = check.owner_id != actor->id;
    if (forUser.value_or(actor->id) != check.owner_id)
        throw Invalid(forOther ? "this request pairs a device into account " + std::to_string(check.owner_id) +
                                     ": approve it naming that account (user_id)"
                               : "this request pairs a device into your own account: approve it without another "
                                 "account");
    std::shared_ptr<rbac::identities::User> target;
    if (forOther) {
        requirePairForOthers(actor);
        target = pairingTarget(check.owner_id);
    }
    // Scoped devices: the approver decides, never wider than the request asked; by default what it asked.
    const auto granted = scope.value_or(check.requested_scope.value_or("destructive"));
    if (check.requested_scope && deviceScopeRank(granted) > deviceScopeRank(*check.requested_scope))
        throw Invalid("the device asked for " + *check.requested_scope + " access; approve it with that or less");
    const auto chosen = vh::device::crypto::normalizeCode(code).value_or("");
    const auto codeDigest = vh::device::crypto::sha256(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(chosen.data()), chosen.size()));
    // A scope narrower than destructive is part of the target, so an approval for one scope never pairs another (and
    // an unscoped approval's target is exactly what it was before scopes).
    auth::stepup::require(auth::stepup::Family::DeviceTrust,
                          "device.pairing.approve:" + requestId + ":" + check.device_id + ":" +
                              vh::device::crypto::toHex(codeDigest).substr(0, 16) +
                              (granted == "destructive" ? std::string() : ":" + granted) +
                              (forOther ? ":user:" + std::to_string(check.owner_id) : std::string()));
    const auto claim = pairing().beginApproval(actor->id, requestId, code, PairingClock::now());
    Device device;
    try {
        db::query::device::NewDevice row{.user_id = claim.owner_id, .approved_by = actor->id, .name = claim.name,
                                         .platform = claim.platform, .app_version = claim.app_version,
                                         .spki_sha256 = claim.device_id, .last_ip = claim.source_ip,
                                         .relayed = claim.relayed, .scope = granted};
        if (claim.approval_key) {
            row.approval_key_spki = claim.approval_key->spkiDer;
            row.approval_key_sha256 = vh::device::crypto::toHex(claim.approval_key->spkiSha256);
        }
        device = Devices::insert(row);
    } catch (...) {
        pairing().abortApproval(requestId, PairingClock::now());
        throw;
    }
    pairing().finishApproval(requestId, device.id, PairingClock::now());
    nlohmann::json details{{"device", device.id}, {"via", device.paired_via},
                           {"key", shortId(device.spki_sha256)}, {"source_ip", claim.source_ip},
                           {"scope", device.scope},
                           {"requested_scope", check.requested_scope ? nlohmann::json(*check.requested_scope)
                                                                     : nlohmann::json(nullptr)}};
    // Another account's device: the audit names both, the approver (actor) and the account it acts as.
    if (target) {
        details["user_id"] = target->id;
        details["user"] = target->name();
    }
    vh::audit::record({.action = "device.pairing.approve", .actor_id = actor->id, .actor = actor->name(),
                       .details = std::move(details)},
                      "[ops::devices] " + actor->name() + " approved device " + shortId(device.spki_sha256) + " ('" +
                          device.name + "', " + device.platform + ") from " + claim.source_ip +
                          (claim.relayed ? " via Vaulthalla Cloud" : "") + " with " + device.scope + " access" +
                          (check.requested_scope ? " (it asked for " + *check.requested_scope + ")" : std::string()) +
                          (target ? " for " + target->name() : std::string()));
    if (claim.approval_key)
        vh::audit::record({.action = "device.approval.key.register", .actor_id = actor->id, .actor = actor->name(),
                       .details = {{"device", device.id}, {"via", "pairing"}, {"user_id", device.user_id},
                                   {"key", vh::device::crypto::toHex(claim.approval_key->spkiSha256).substr(0, 16)}}},
                      "[ops::devices] device " + shortId(device.spki_sha256) +
                          " was paired with an approval key");
    return device;
}

void deny(const Actor& actor, const std::string& requestId) {
    requireUser(actor);
    pairing().deny(actor->id, requestId, PairingClock::now());
    log::Registry::audit()->info("[ops::devices] {} denied pairing request {}", actor->name(), requestId);
}

// ---- pairing, device side

vh::device::PairRequestReceipt pairRequest(const vh::device::Peer& peer, const PairRequest& req) {
    const auto commitment = vh::device::crypto::hashFromHex(req.commitment);
    if (!commitment) throw Invalid("commitment must be 64 hex digits");
    vh::device::PairRequestInput input{.name = validName(req.name), .platform = validPlatform(req.platform),
                                       .app_version = validAppVersion(req.app_version), .commitment = *commitment};
    // design/cloud/relay.md: a browser holds no approval key (#361): approvals reach a person in the web console.
    if (req.approval_key && peer.relayed) throw Invalid("a device paired through Vaulthalla Cloud registers no approval key");
    if (req.approval_key) {
        const auto der = vh::device::crypto::fromBase64(*req.approval_key);
        if (!der || der->empty()) throw Invalid("approval_key must be standard base64 (with padding)");
        input.approval_key = validApprovalKey(*der, peer);
    }
    if (req.scope) input.requested_scope = validDeviceScope(*req.scope);
    // A key that is (or was) a device here never pairs again: pairing always uses a fresh key (spec §6). A linked
    // server's key (design/peers/link.md) is never a device either.
    if (Devices::spkiKnown(peer.spkiHex) || db::query::peer::Peers::spkiKnown(peer.spkiHex))
        throw Conflict("this device key is already known to this node; pair with a new key");
    return pairing().request(peer, input, PairingClock::now());
}

std::time_t pairConfirm(const vh::device::Peer& peer, const std::string& requestId, const std::string& nonceDevice) {
    const auto nonce = vh::device::crypto::hashFromHex(nonceDevice);
    if (!nonce) throw Invalid("nonce_device must be 64 hex digits");
    return pairing().confirm(peer, requestId, *nonce, serverIdentityOrThrow()->spkiSha256(), PairingClock::now());
}

PairStatus pairStatus(const vh::device::Peer& peer, const std::string& requestId) {
    const auto status = pairing().status(peer, requestId, PairingClock::now());
    PairStatus out{.state = status.state};
    if (status.state == vh::device::RequestState::Approved) {
        out.node_id = Devices::nodeId();
        out.node_name = nodeName();
        out.device_id = status.device_id;
    }
    return out;
}

// ---- devices

std::vector<Device> list(const Actor& actor, const bool all) {
    requireUser(actor);
    if (all) requireSuperAdmin(actor, "list every user's devices");
    auto out = all ? Devices::listAll() : Devices::listForUser(actor->id);
    for (auto& d : out) d.tls_group = protocols::device::tls::deviceGroup(d.id);
    return out;
}

Device get(const Actor& actor, const Ref& device) {
    requireUser(actor);
    return resolve(actor, device);
}

Device rename(const Actor& actor, const Ref& device, const std::string& name) {
    requireUser(actor);
    const auto row = resolve(actor, device);
    const auto next = validName(name);
    auto renamed = Devices::rename(row.id, next);
    if (!renamed) throw NotFound("no device '" + device + "'");
    log::Registry::audit()->info("[ops::devices] {} renamed device {} '{}' -> '{}'", actor->name(),
                                 shortId(row.spki_sha256), row.name, next);
    return *renamed;
}

Device revoke(const Actor& actor, const Ref& device, const vh::device::Peer* self) {
    // The device itself ("Unpair this Mac") acts as its user, so the visibility rule in resolve() already admits it.
    requireUser(actor);
    const auto row = resolve(actor, device);
    // Scoped devices: one may unpair itself ("remove this app"), never another device.
    if (self && self->scoped() && self->deviceRowId != row.id)
        throw Refused("device_scope", "a device with limited access can unpair only itself");
    // #362: the device's key-backup grant ends with it, in the revocation's transaction; audited here.
    const auto grant = db::query::device::BackupGrants::liveForDevice(row.id);
    auto revoked = Devices::revoke(row.id);
    if (!revoked) throw NotFound("no device '" + device + "'");
    if (grant)
        if (const auto ended = db::query::device::BackupGrants::byId(grant->id); ended && !ended->live())
            backup_grants::auditRevoked({*ended}, backup_grants::Revocation::DeviceRevoked, actor->id);
    // The device revoking itself keeps its own connection until its reply is out (the ws handler closes it then).
    const auto closed = protocols::device::closeDeviceSessions(row.id, self);
    log::Registry::audit()->info("[ops::devices] {} revoked device {} ('{}', user {}){}; closed {} live session(s)",
                                 actor->name(), shortId(row.spki_sha256), row.name, row.user_name,
                                 self && self->deviceRowId == row.id ? " from the device itself" : "", closed);
    return *revoked;
}

Device setScope(const Actor& actor, const Ref& device, const std::string& scope, const vh::device::Peer* self) {
    requireUser(actor);
    (void)validDeviceScope(scope);
    // Never from a scoped device, and never by a device for itself: an agent can't widen its own access.
    if (self && self->scoped())
        throw Refused("device_scope", "a device with limited access can't change any device's scope");
    const auto row = resolve(actor, device);
    if (self && self->deviceRowId == row.id)
        throw Refused("device_scope", "a device's scope is changed from another session, never by the device itself");
    if (row.revoked()) throw Conflict("that device was unpaired");
    if (row.scope == scope) return row;
    const bool widens = deviceScopeRank(scope) > deviceScopeRank(row.scope);
    if (widens) {
        if (row.user_id != actor->id) throw Denied("only the device's own user can give it more access");
        auth::stepup::require(auth::stepup::Family::DeviceTrust,
                              "device.scope.set:" + std::to_string(row.id) + ":" + scope);
    }
    auto changed = Devices::setScope(row.id, scope);
    if (!changed) throw Conflict("that device was unpaired");
    // Its live sessions run under the scope read at their handshake: they end, and the device reconnects under this one.
    const auto closed = protocols::device::closeDeviceSessions(row.id, nullptr);
    vh::audit::record({.action = "device.scope.set", .actor_id = actor->id, .actor = actor->name(),
                       .details = {{"device", row.id}, {"from", row.scope}, {"to", scope}, {"widened", widens},
                                   {"sessions_closed", static_cast<int64_t>(closed)}}},
                      "[ops::devices] " + actor->name() + " set the scope of device " + shortId(row.spki_sha256) +
                          " from " + row.scope + " to " + scope);
    return *changed;
}

std::string rotateIdentity(const Actor& actor, const vh::device::Peer& peer, const std::vector<uint8_t>& certificate,
                           const int64_t timestamp, const std::vector<uint8_t>& signature) {
    requireActor(actor);
    if (!peer.deviceRowId) throw Refused("device_unknown", "this device is not paired with this node");
    const auto row = Devices::byId(*peer.deviceRowId);
    if (!row || row->revoked() || row->user_id != actor->id)
        throw Refused("device_unknown", "this device is not paired with this node");

    const auto newKey = vh::device::crypto::p256KeyOfCertificate(certificate);
    const auto verifyProof = [&](const vh::device::crypto::Hash& newSpki) {
        const auto now = static_cast<int64_t>(PairingClock::to_time_t(PairingClock::now()));
        if (timestamp < now - kRotationClockSkewSeconds || timestamp > now + kRotationClockSkewSeconds)
            throw Invalid("the rotation timestamp is more than 5 minutes from this node's clock");
        const auto message = vh::device::crypto::rotationMessage(newSpki, serverIdentityOrThrow()->spkiSha256(),
                                                                  static_cast<uint64_t>(timestamp));
        if (!vh::device::crypto::verifyEcdsaP256Sha256(peer.spkiDer, message, signature))
            throw Invalid("the rotation signature does not verify under this connection's key");
    };

    // 1. The connection's key must be the row's current key. A connection still on the previous key may only
    //    retry the rotation that already happened (the reply was lost): same new key succeeds, another conflicts.
    if (peer.spkiHex != row->spki_sha256) {
        if (row->previous_spki_sha256 == peer.spkiHex && newKey &&
            vh::device::crypto::toHex(newKey->spkiSha256) == row->spki_sha256) {
            verifyProof(newKey->spkiSha256);
            return row->spki_sha256;
        }
        throw Conflict("this device's key was already rotated to another key");
    }
    // 2. The certificate carries a P-256 key.
    if (!newKey) throw Invalid("certificate must be a DER X.509 certificate with an ECDSA P-256 key");
    const auto newHex = vh::device::crypto::toHex(newKey->spkiSha256);
    // 3. A key no device has ever had (current or previous, revoked included).
    if (Devices::spkiKnown(newHex)) throw Conflict("the new key is already known to this node");
    // 4 + 5. Fresh, and endorsed by the old key for this node.
    verifyProof(newKey->spkiSha256);

    if (!Devices::rotate(row->id, peer.spkiHex, newHex))
        throw Conflict("this device's key changed meanwhile; reconnect and try again");
    log::Registry::audit()->info("[ops::devices] device {} ('{}', user {}) rotated its key to {}", shortId(row->spki_sha256),
                                 row->name, row->user_name, shortId(newHex));
    return newHex;
}

void registerApprovalKey(const Actor& actor, const vh::device::Peer& peer, const std::vector<uint8_t>& spkiDer) {
    requireUser(actor);
    if (!peer.deviceRowId) throw Refused("device_unknown", "this device is not paired with this node");
    const auto row = Devices::byId(*peer.deviceRowId);
    if (!row || row->revoked() || row->user_id != actor->id)
        throw Refused("device_unknown", "this device is not paired with this node");
    const auto key = validApprovalKey(spkiDer, peer);
    if (db::query::device::ApprovalKeys::forDevice(row->id))
        throw Conflict("this device already has an approval key (a device registers one once)");
    const auto keyHex = vh::device::crypto::toHex(key.spkiSha256);
    // The device's first key (Cooper, 2026-12-02): a full-access device connected directly registers it itself, since
    // the paired Mac is already trusted by its pinned mTLS key; anything else needs a person's device.trust approval
    // in the web console (design 6.2) for exactly this device and key.
    const auto target = "device.approval.key.register:" + std::to_string(row->id) + ":" + keyHex;
    bool self = false;
    if (!peer.scoped() && !peer.readOnly()) self = auth::stepup::requireForFirstApprovalKey(target);
    else auth::stepup::require(auth::stepup::Family::DeviceTrust, target);
    const std::string via = self ? "device_self" : "console_approval";
    (void)db::query::device::ApprovalKeys::registerKey(row->id, key.spkiDer, keyHex, via);
    vh::audit::record({.action = "device.approval.key.register", .actor_id = actor->id, .actor = actor->name(),
                   .details = {{"device", row->id}, {"via", via}, {"key", keyHex.substr(0, 16)}}},
                  "[ops::devices] device " + shortId(row->spki_sha256) + " registered an approval key (" + via + ")");
}

ServerIdentityInfo serverIdentity(const vh::device::Peer& peer) {
    if (!peer.deviceRowId) throw Refused("device_unknown", "this device is not paired with this node");
    return {.spki_sha256 = serverIdentityOrThrow()->spkiHex()};
}

// ---- endpoint advertisement

Endpoints endpoints(const vh::device::Peer& peer) {
    if (!peer.deviceRowId) throw Refused("device_unknown", "this device is not paired with this node");
    return {.node_id = protocols::device::endpoints::nodeId(), .advertisement = protocols::device::endpoints::current()};
}

PairingBootstrap pairingBootstrap(const Actor& actor) {
    requireUser(actor);
    PairingBootstrap out{.node_id = protocols::device::endpoints::nodeId(),
                         .endpoints = protocols::device::endpoints::current()};
    if (const auto identity = vh::device::currentServerIdentity()) out.server_spki_sha256 = identity->spkiHex();
    return out;
}

// ---- the listener's exposure

protocols::device::ListenerStatus remoteStatus(const Actor& actor) {
    requireSuperAdmin(actor, "see the device listener's settings");
    if (const auto service = runtime::Manager::instance().getDeviceServer(); service && service->isRunning())
        return service->listenerStatus();
    const auto cfg = vh::config::Registry::get().device_server;
    protocols::device::ListenerStatus out{.enabled = cfg.enabled, .remote = cfg.remote, .port = cfg.port};
    if (const auto identity = vh::device::currentServerIdentity()) out.server_spki_sha256 = identity->spkiHex();
    return out;
}

RemoteDiagnostics remoteDiagnostics(const Actor& actor) {
    const auto status = remoteStatus(actor);  // super admins only
    auto advertisement = protocols::device::endpoints::current();
    return {.bind = status.bind,
            .ipv6 = status.ipv6,
            .candidates = std::move(advertisement.candidates),
            .firewall = platform::network::detectFirewall(advertisement.port),
            .last_remote_device = protocols::device::endpoints::lastRemoteDevice()};
}

protocols::device::ListenerStatus setRemote(const Actor& actor, const bool enabled) {
    (void)ops::config::setDeviceRemote(actor, enabled);
    return remoteStatus(actor);
}

}
