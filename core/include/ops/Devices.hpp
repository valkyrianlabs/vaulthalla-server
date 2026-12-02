#pragma once

#include "device/Device.hpp"
#include "device/Fwd.hpp"
#include "device/Pairing.hpp"
#include "ops/Actor.hpp"
#include "platform/Network.hpp"
#include "protocols/device/Endpoints.hpp"
#include "protocols/device/Fwd.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// Paired devices (Vaulthalla Desktop), shared by `vh device ...` and the ws device.* commands. D3: a device acts as
// the account it was paired into, with that account's RBAC, and there are no device permissions: any signed-in user may
// open a pairing window and approve devices for their own account; super admins may list and revoke every device, and
// pair a device into another account (no admin permission governs other people's devices, so nothing else may), as a
// person only (never an agent, a scoped device or a relayed one). The listener's network exposure (remote connections)
// is a daemon setting: super admins only, like settings.update.
//
// The device's own side of pairing and rotation (device.pair.*, device.identity.rotate) takes the connection's Peer
// (its key, decided at the TLS handshake) instead of an actor.
namespace vh::ops::devices {

using vh::device::Device;

// ---- pairing, owner side

// Opens the caller's window for their own account, or with `forUser` (another account that can sign in) one whose
// requests the caller answers and whose devices act as that account: mayPairForOthers only (ops::Denied for anyone but
// a super admin, ops::Refused "device_scope" from an agent, a scoped or a relayed device). Audited device.pairing.open
// with the account.
[[nodiscard]] vh::device::PairingWindow openWindow(const Actor& actor,
                                                   std::optional<uint32_t> forUser = std::nullopt);
// Whether `actor`, where the call comes from, may pair a device into another account (what device.pairing.open and
// .pending answer as may_pair_for_others).
[[nodiscard]] bool mayPairForOthers(const Actor& actor);
// Closes the window the caller opened. With `any`, whoever's window is open (super admins only; `vh device pair
// --close --any`). False when no such window was open.
bool closeWindow(const Actor& actor, bool any = false);

struct PendingList {
    std::optional<vh::device::PairingWindow> window{};  // the window the caller opened, if any
    std::vector<vh::device::PendingRequest> requests{};
};
[[nodiscard]] PendingList pending(const Actor& actor);

// Number matching: `code` must be the one the device shows (any other code denies the request: ops::Invalid).
// Scoped devices: `scope` (read | write | destructive) is what the device may do; absent: what the request asked, else
// destructive. Never wider than the request asked (ops::Invalid). A narrower scope is part of the device.trust target.
// A request in a window opened for another account pairs into that account: `forUser` must name it (ops::Invalid
// otherwise, and for naming any account on one's own request), the caller must still be allowed (mayPairForOthers),
// and ":user:<id>" ends the device.trust target. Audited with both the approver and the account.
[[nodiscard]] Device approve(const Actor& actor, const std::string& requestId, const std::string& code,
                             const std::optional<std::string>& scope = std::nullopt,
                             std::optional<uint32_t> forUser = std::nullopt);
void deny(const Actor& actor, const std::string& requestId);

// ---- pairing, device side

struct PairRequest {
    std::string name{};
    std::string platform{};
    std::string app_version{};
    std::string commitment{};  // 64 hex
    // #361: the device's approval key, a P-256 SubjectPublicKeyInfo (standard base64 of its 91-byte DER). Optional;
    // shown with the request (approval_key_present) and registered with the device when it is approved.
    std::optional<std::string> approval_key{};
    // Scoped devices: the access asked for (read | write | destructive); the approver decides, equal or narrower.
    std::optional<std::string> scope{};
};
[[nodiscard]] vh::device::PairRequestReceipt pairRequest(const vh::device::Peer& peer, const PairRequest& req);
[[nodiscard]] std::time_t pairConfirm(const vh::device::Peer& peer, const std::string& requestId,
                                      const std::string& nonceDevice);

struct PairStatus {
    vh::device::RequestState state{};
    std::optional<std::string> node_id{};
    std::optional<std::string> node_name{};
    std::optional<std::string> device_id{};
};
[[nodiscard]] PairStatus pairStatus(const vh::device::Peer& peer, const std::string& requestId);

// ---- devices

// A device as the caller names it: its device id (the current key's SPKI hash, 64 hex), the row id, or (CLI) an
// unambiguous prefix of at least 8 hex digits of the device id.
using Ref = std::string;

// The caller's devices; with `all`, every device (super admins only). Revoked devices are listed with revoked_at.
[[nodiscard]] std::vector<Device> list(const Actor& actor, bool all = false);
[[nodiscard]] Device get(const Actor& actor, const Ref& device);
[[nodiscard]] Device rename(const Actor& actor, const Ref& device, const std::string& name);
// The device's user, a super admin, or the device itself (`self`: the calling connection, which acts as its user).
// Closes the device's live sessions. Revocation is final.
// A scoped `self` may revoke only itself (ops::Refused device_scope).
Device revoke(const Actor& actor, const Ref& device, const vh::device::Peer* self = nullptr);

// Scoped devices: sets a device's scope. Narrowing: its user or a super admin, no step-up. Widening: its user only,
// device.trust "device.scope.set:<row>:<scope>". Refused (device_scope) from a scoped `self`, and from the device
// itself. Closes the device's live sessions. Audited device.scope.set.
Device setScope(const Actor& actor, const Ref& device, const std::string& scope,
                const vh::device::Peer* self = nullptr);

// device.identity.rotate (spec §4): on the device's own session, `certificate` (DER) endorsed by the old key's
// `signature` over the rotation message. Returns the new device id.
[[nodiscard]] std::string rotateIdentity(const Actor& actor, const vh::device::Peer& peer,
                                         const std::vector<uint8_t>& certificate, int64_t timestamp,
                                         const std::vector<uint8_t>& signature);

// device.approval.key.register (#361, MFA design note 6.2): an already-paired device registers its approval key once,
// on its own session. A full-access device connected directly does it with no approval (Cooper, 2026-12-02;
// stepup::requireForFirstApprovalKey: registered_via device_self, the recovery cooldown still applies); any other
// caller needs a person's console approval (device.approval.request: a device.trust grant for the target
// "device.approval.key.register:<device row>:<key SPKI SHA-256 hex>", registered_via console_approval).
// ops::Conflict when the device has (or had) one or the key is known here: a second key is a replacement
// (device.approval.key.replace), signed by the current one.
void registerApprovalKey(const Actor& actor, const vh::device::Peer& peer, const std::vector<uint8_t>& spkiDer);

struct ServerIdentityInfo {
    std::string spki_sha256{};
    // Spec §5's announcement (next key, switch time) is not implemented: the daemon has one key until it is
    // regenerated, which makes every Desktop pair again.
};
[[nodiscard]] ServerIdentityInfo serverIdentity(const vh::device::Peer& peer);

// ---- endpoint advertisement (docs/reference/transfer-protocol.md §1)

struct Endpoints {
    std::string node_id{};
    protocols::device::endpoints::Advertisement advertisement{};
};
// device.endpoints: a paired device's own session only (no address disclosure before a device is trusted).
[[nodiscard]] Endpoints endpoints(const vh::device::Peer& peer);

struct PairingBootstrap {
    std::string node_id{};
    std::string server_spki_sha256{};  // empty until the listener has loaded its identity
    protocols::device::endpoints::Advertisement endpoints{};
};
// What device.pairing.open adds for the "Pair a device" dialog (any signed-in user, as openWindow).
[[nodiscard]] PairingBootstrap pairingBootstrap(const Actor& actor);

// ---- the listener's exposure (super admins only)

[[nodiscard]] protocols::device::ListenerStatus remoteStatus(const Actor& actor);

struct RemoteDiagnostics {
    std::vector<std::string> bind{};
    bool ipv6 = false;
    std::vector<protocols::device::endpoints::Candidate> candidates{};
    platform::network::FirewallState firewall{};
    std::optional<protocols::device::endpoints::RemoteContact> last_remote_device{};
};
// device.remote.status's `diagnostics` (§1.3).
[[nodiscard]] RemoteDiagnostics remoteDiagnostics(const Actor& actor);
// Persists device_server.remote (config.yaml, kept across restarts and upgrades) and rebinds the listener now.
[[nodiscard]] protocols::device::ListenerStatus setRemote(const Actor& actor, bool enabled);

}
