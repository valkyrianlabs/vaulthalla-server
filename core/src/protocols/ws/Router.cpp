#include "protocols/ws/Router.hpp"

#include "auth/mfa/Pending.hpp"
#include "auth/stepup/StepUp.hpp"
#include "auth/session/Manager.hpp"
#include "log/Registry.hpp"
#include "config/Config.hpp"
#include "protocols/ws/Envelope.hpp"
#include "protocols/ws/LogRedaction.hpp"
#include "protocols/ws/Session.hpp"
#include "protocols/ws/ShareRateLimit.hpp"
#include "protocols/ws/core/handler_templates.hpp"
#include "runtime/Deps.hpp"
#include "rbac/identities/User.hpp"
#include "device/Peer.hpp"
#include "peer/Peer.hpp"
#include "device/ScopeAudit.hpp"
#include "protocols/device/Scope.hpp"
#include "log/AuditOrigin.hpp"
#include "Contract.hpp"  // core/usage: the ws book's per-command effects (scoped devices)

#include <fmt/format.h>

#include <algorithm>
#include <array>
#include <string>
#include <vector>

namespace {
template<size_t N>
bool containsCommand(const std::array<std::string_view, N>& commands, const std::string_view command) {
    return std::ranges::find(commands, command) != commands.end();
}

// The protocol handshake (WsProtocol.hpp). Allowed where meta.contract.get is: pairing-only and paired device sessions,
// and signed-in web sessions (RequireHumanAuth); never an unauthenticated socket (no pre-login build fingerprinting,
// bc342115) or a share session.
constexpr std::string_view kHelloCommand{"meta.hello"};

// Commands that establish, refresh, inspect or end a session. They must work before (or without a valid) access
// token. Everything else under `auth.` (user register/update/delete/get/list, password change) is account
// management and goes through RequireHumanAuth like any other command; a `starts_with("auth")` rule used to
// let unauthenticated sockets reach handlers that dereference session->user. The two auth.passkey commands (#358) are
// discoverable sign-in: their handlers refuse a socket that is signed in, and the device listener and the pending
// mode never reach them.
bool isSessionLifecycleCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"auth.login"},
        std::string_view{"auth.logout"},
        std::string_view{"auth.refresh"},
        std::string_view{"auth.isAuthenticated"},
        std::string_view{"auth.passkey.options"},
        std::string_view{"auth.passkey.login"}
    };
    return containsCommand(commands, command);
}

vh::protocols::ws::ShareRateLimit& shareRateLimit() {
    return vh::protocols::ws::ShareRateLimit::instance();
}

std::string refusalClient(const vh::protocols::ws::Session& session) {
    auto out = !session.clientAddress.empty() ? session.clientAddress
                                              : (session.ipAddress.empty() ? "unknown" : session.ipAddress);
    if (const auto& peer = session.devicePeer()) out += " (device " + peer->shortId() + ")";
    // What the client said it is in meta.hello (validated printable ASCII).
    if (const auto client = session.clientInfo(); !client.name.empty())
        out += " [" + client.name + (client.version.empty() ? "" : " " + client.version) + "]";
    return out;
}

// The command string is client-supplied: keep it short and printable before it reaches a log line.
std::string printableCommand(const std::string_view command) {
    constexpr std::size_t kMaxLoggedCommand = 64;
    std::string out;
    out.reserve(std::min(command.size(), kMaxLoggedCommand) + 3);
    for (const char c : command.substr(0, kMaxLoggedCommand))
        out.push_back(c >= 0x20 && c < 0x7f ? c : '?');
    if (command.size() > kMaxLoggedCommand) out += "...";
    return out;
}
}

namespace vh::protocols::ws {

using namespace core;
using namespace model;

void Router::registerWs(const std::string& cmd, RawWsHandler fn) {
    handlers_[cmd] = makeWsHandler(cmd, std::move(fn));
}

void Router::registerPayload(const std::string& cmd, RawPayloadHandler fn) {
    handlers_[cmd] = makePayloadHandler(cmd, std::move(fn));
}

void Router::registerPayloadOnly(const std::string &cmd, RawPayloadHandlerOnly fn) {
    handlers_[cmd] = makePayloadOnlyHandler(cmd, std::move(fn));
}

void Router::registerHandlerWithToken(const std::string& cmd, RawHandlerWithToken fn) {
    handlers_[cmd] = makeHandlerWithToken(cmd, std::move(fn));
}

void Router::registerSessionOnlyHandler(const std::string& cmd, RawSessionOnly fn) {
    handlers_[cmd] = makeSessionOnlyHandler(cmd, std::move(fn));
}

void Router::registerEmptyHandler(const std::string& cmd, RawEmpty fn) {
    handlers_[cmd] = makeEmptyHandler(cmd, std::move(fn));
}

void Router::registerHandler(const std::string& cmd, Handler h) {
    handlers_[cmd] = std::move(h);
}

std::vector<std::string> Router::commands() const {
    std::vector<std::string> out;
    out.reserve(handlers_.size());
    for (const auto& [command, _] : handlers_) out.push_back(command);
    std::ranges::sort(out);
    return out;
}

void Router::logRefusal(const std::string& label, const std::string_view suffix, const std::string_view detail) {
    const auto logger = log::Registry::ws();
    const auto decision = refusalLog_.record(label);
    for (const auto& summary : decision.summaries)
        logger->warn("[Router] {}: suppressed {} more in {}s", summary.label, summary.suppressed, summary.span.count());
    if (decision.warn) logger->warn("[Router] {}{}", label, suffix);
    logger->debug("[Router] {}{}{}", label, suffix, detail);
}

std::string Router::commandForLog(const std::string_view command) const {
    // Throttle labels key on the command, so an unregistered (client-invented) name must not mint a fresh label
    // per request: they all share one.
    if (handlers_.contains(std::string(command)) || ShareRateLimit::isLimitedCommand(command))
        return fmt::format("'{}'", command);
    return "an unregistered command";
}

bool Router::isPublicShareCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"share.session.open"},
        std::string_view{"share.email.challenge.start"},
        std::string_view{"share.email.challenge.confirm"}
    };
    return containsCommand(commands, command);
}

bool Router::isPackageVisitorCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"package.public.open"},
        std::string_view{"package.public.code"},
        std::string_view{"package.public.confirm"}
    };
    return containsCommand(commands, command);
}

bool Router::isShareFilesystemCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"share.fs.metadata"},
        std::string_view{"share.fs.list"}
    };
    return containsCommand(commands, command);
}

namespace {
bool isShareNativeFilesystemCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"fs.metadata"},
        std::string_view{"fs.list"}
    };
    return containsCommand(commands, command);
}

bool isShareNativeDownloadCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"fs.download.start"},
        std::string_view{"fs.download.chunk"},
        std::string_view{"fs.download.cancel"}
    };
    return containsCommand(commands, command);
}

bool isShareNativeUploadCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"fs.upload.start"},
        std::string_view{"fs.upload.finish"},
        std::string_view{"fs.upload.cancel"}
    };
    return containsCommand(commands, command);
}
}

bool Router::isShareDownloadCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"share.download.start"},
        std::string_view{"share.download.chunk"},
        std::string_view{"share.download.cancel"}
    };
    return containsCommand(commands, command);
}

bool Router::isSharePreviewCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"share.preview.get"}
    };
    return containsCommand(commands, command);
}

bool Router::isShareUploadCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"share.upload.start"},
        std::string_view{"share.upload.finish"},
        std::string_view{"share.upload.cancel"}
    };
    return containsCommand(commands, command);
}

bool Router::isShareModeCommand(const std::string_view command) {
    return isPublicShareCommand(command) ||
           isPackageVisitorCommand(command) ||
           isShareFilesystemCommand(command) ||
           isShareNativeFilesystemCommand(command) ||
           isShareNativeDownloadCommand(command) ||
           isShareNativeUploadCommand(command) ||
           isShareDownloadCommand(command) ||
           isSharePreviewCommand(command) ||
           isShareUploadCommand(command);
}

bool Router::isAuthenticatedShareManagementCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"share.link.create"},
        std::string_view{"share.link.get"},
        std::string_view{"share.link.list"},
        std::string_view{"share.link.update"},
        std::string_view{"share.link.revoke"},
        std::string_view{"share.link.rotate_token"}
    };
    return containsCommand(commands, command);
}

bool Router::isLockboxPublicCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"lockbox.public.open"},
        std::string_view{"lockbox.public.submit"}
    };
    return containsCommand(commands, command);
}

bool Router::isLockboxCommand(const std::string_view command) { return command.starts_with("lockbox."); }

bool Router::isDevicePairCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"device.pair.request"},
        std::string_view{"device.pair.confirm"},
        std::string_view{"device.pair.status"}
    };
    return containsCommand(commands, command);
}

bool Router::isDeviceOnlyCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"device.identity.rotate"},
        std::string_view{"device.server.identity"},
        std::string_view{"device.endpoints"},
        // #361: a device asks for and answers approvals on its own session only.
        std::string_view{"device.approval.challenge"},
        std::string_view{"device.approval.submit"},
        std::string_view{"device.approval.request"},
        std::string_view{"device.approval.status"},
        std::string_view{"device.approval.key.register"},
        std::string_view{"device.approval.key.replace"}
    };
    return containsCommand(commands, command);
}

bool Router::isPeerPairCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"peer.pair.request"},
        std::string_view{"peer.pair.confirm"},
        std::string_view{"peer.pair.status"}
    };
    return containsCommand(commands, command);
}

bool Router::isPeerWireCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"peer.hello"},
        std::string_view{"peer.ping"},
        std::string_view{"peer.prices.artifact"},
        std::string_view{"peer.endpoints"},
        std::string_view{"peer.identity.rotate"},
        std::string_view{"peer.unlinked"},
        // Packages one server hands out for the other (handler/PeerProxy.hpp).
        std::string_view{"peer.proxy.offer"},
        std::string_view{"peer.proxy.visit"},
        std::string_view{"peer.proxy.fetch"},
        std::string_view{"peer.proxy.links"},
        std::string_view{"peer.proxy.refused"},
        std::string_view{"peer.proxy.room"},
        // Mirror phase 2 wave 3, piece A: starting a mirror (handler/Mirrors.hpp).
        std::string_view{"peer.mirror.offer"},
        std::string_view{"peer.mirror.answer"},
        std::string_view{"peer.mirror.keys"},
        std::string_view{"peer.mirror.begin"},
        std::string_view{"peer.mirror.grant"},
        std::string_view{"peer.mirror.cancel"},
        // The server mirror's data plane (wave 3 piece B; handler/MirrorFollow.hpp).
        std::string_view{"peer.mirror.tree"},
        std::string_view{"peer.mirror.log"},
        std::string_view{"peer.mirror.ack"},
        std::string_view{"peer.mirror.notify"},
        // A change made on the mirror (wave 4 piece B; handler/MirrorFollow.hpp).
        std::string_view{"peer.mirror.submit"},
        std::string_view{"peer.mirror.submit-linked"},
        std::string_view{"peer.mirror.account-roles"},
        // Leaving a mirror (wave 5 piece A; handler/MirrorLeave.hpp).
        std::string_view{"peer.mirror.detached"},
        std::string_view{"peer.mirror.deleting"},
        // Resync (wave 5 piece B; handler/MirrorFollow.hpp).
        std::string_view{"peer.mirror.resync"},
        // The planned switch (wave 5 piece B; handler/MirrorFollow.hpp).
        std::string_view{"peer.mirror.switch.request"},
        std::string_view{"peer.mirror.switch.prepare"},
        std::string_view{"peer.mirror.switch.commit"},
        // Take over: the old core learns (wave 5 piece B; handler/MirrorFollow.hpp).
        std::string_view{"peer.mirror.promoted"},
        // Relink (handler/MirrorFollow.hpp).
        std::string_view{"peer.mirror.relink.request"},
        std::string_view{"peer.mirror.relink.answer"},
        std::string_view{"peer.mirror.relink.propose"},
        std::string_view{"peer.mirror.relink.cancel"},
        std::string_view{"peer.mirror.relink.state"},
        std::string_view{"peer.mirror.relink.tree"},
        std::string_view{"peer.mirror.relink.prepare"},
        std::string_view{"peer.mirror.relink.go"},
        std::string_view{"peer.mirror.relink.abort"},
        // Key rotation on a mirrored vault (handler/Mirrors.hpp).
        std::string_view{"peer.mirror.key"},
        // Opaque copies (#554; handler/OpaqueMirrors.hpp): exactly mirror/opaque/Wire.hpp's commands
        // (OpaqueMirrorWire.EveryCommandIsAPeerWireCommand keeps the two lists equal).
        std::string_view{"peer.opaque.offer"},
        std::string_view{"peer.opaque.answer"},
        std::string_view{"peer.opaque.cancel"},
        // The opaque publisher's instructions (#554 slice E; mirror/opaque/Hosted.hpp).
        std::string_view{"peer.opaque.objects"},
        std::string_view{"peer.opaque.generations"},
        std::string_view{"peer.opaque.delete"},
        std::string_view{"peer.opaque.retention"},
        // Ending a copy (#554 slice G1; mirror/opaque/Teardown.hpp).
        std::string_view{"peer.opaque.end"},
        std::string_view{"peer.opaque.removed"},
        // Claiming an orphaned copy over the link (#554; mirror/opaque/Orphans.hpp).
        std::string_view{"peer.opaque.verifier"},
        std::string_view{"peer.opaque.orphans"},
        std::string_view{"peer.opaque.claim"},
        std::string_view{"peer.opaque.claim.end"},
        std::string_view{"peer.opaque.claim.envelopes"},
        // Keeping the holder as the claimant's copy (#554; mirror/opaque/Rebind.hpp).
        std::string_view{"peer.opaque.rebind"},
        std::string_view{"peer.opaque.rebind.state"}
    };
    return containsCommand(commands, command);
}

bool Router::isRelayedReadCommand(const std::string_view command) {
    constexpr std::array commands{
        std::string_view{"meta.hello"},
        std::string_view{"meta.contract.get"},
        std::string_view{"storage.vault.list"},
        std::string_view{"storage.vault.accessible.list"},
        std::string_view{"storage.vault.get"},
        std::string_view{"fs.list"},
        std::string_view{"fs.dir.list"},
        std::string_view{"fs.metadata"},
        std::string_view{"fs.download.start"},
        std::string_view{"fs.download.chunk"},
        std::string_view{"fs.download.cancel"},
        std::string_view{"fs.changes.list"},
        std::string_view{"fs.changes.subscribe"},
        std::string_view{"fs.changes.unsubscribe"},
        std::string_view{"device.list"}
    };
    return containsCommand(commands, command);
}

bool Router::isScopedDeviceForbidden(const std::string_view command) {
    // health.finding.: whether a warning has been dealt with is decided by a human (design/health/findings.md §7).
    // setup.guide., settings.change.: one command answers for many settings, some of which are refused by name below or count
    // as destructive.
    for (const std::string_view prefix : {"device.pair", "device.approval.", "device.backup.grant.", "connector.", "peer.",
                                          "mirror.", "health.finding.", "setup.guide.", "settings.change."})
        if (command.starts_with(prefix)) return true;
    // Credential requests and their sealed answers are never an agent's (design/core/lockbox.md, property 7).
    if (isLockboxCommand(command)) return true;
    constexpr std::array exact{std::string_view{"vault.keys.export"}, std::string_view{"vault.keys.export.confirm"},
                               std::string_view{"vault.keys.import"}, std::string_view{"device.scope.set"},
                               // Where the server may get prices from is the operator's trust decision (#547).
                               std::string_view{"pricing.source.set"}};
    return containsCommand(exact, command);
}

bool Router::scopedDeviceMayRun(const std::string_view command, const std::string_view scope) {
    if (isScopedDeviceForbidden(command)) return false;
    const auto effect = ::vh::contract::ws::effectOf(command);
    // An unknown command (or one without an effect) is refused: fail closed.
    return effect && protocols::device::scope::allows(scope, *effect);
}

model::Response Router::unknownCommand(std::string&& command, json&& msg) {
    // The text stays what clients before the code matched on.
    return {std::move(command), std::move(msg), Status::ERROR, json{{"code", "unknown_command"}}, "Unknown command"};
}

Router::CommandAuthDecision Router::classifyCommand(const std::string_view command, const Session& session) {
    // design/core/lockbox.md: the /ws/lockbox socket runs its two commands and nothing else, and no other session
    // (signed in, share, device, peer or anonymous /ws) ever runs them.
    if (session.isLockboxPublic())
        return isLockboxPublicCommand(command) ? CommandAuthDecision::Allow : CommandAuthDecision::Deny;
    if (isLockboxPublicCommand(command)) return CommandAuthDecision::Deny;
    // design/peers/link.md: a linked server, either end of the link. The peer wire set and the protocol handshake,
    // nothing else, whatever it is ever granted (fail closed: a command added later is refused here until it is added
    // to isPeerWireCommand on purpose). A pairing connection this server dialled runs nothing it is sent.
    if (session.isPeerSession()) {
        const auto& principal = session.peerPrincipal();
        if (session.closing() || !principal || principal->pairing || principal->peer_id == 0)
            return CommandAuthDecision::Deny;
        if (principal->api_only && isPeerWireCommand(command) && !vh::peer::apiCommand(command))
            return CommandAuthDecision::Deny;
        if (isPeerWireCommand(command) || command == "meta.contract.get" || command == kHelloCommand)
            return CommandAuthDecision::Allow;
        return CommandAuthDecision::Deny;
    }
    // The device listener: who this is was decided at the TLS handshake, never by a token.
    if (session.isDevicePairing()) {
        if (session.devicePeer() && session.devicePeer()->upgradePeerId && isDevicePairCommand(command))
            return CommandAuthDecision::Deny;
        if (isDevicePairCommand(command) || isPeerPairCommand(command) || command == "meta.contract.get" ||
            command == kHelloCommand)
            return CommandAuthDecision::Allow;
        return CommandAuthDecision::DenyDeviceUnknown;
    }
    if (session.isDeviceSession()) {
        // The canonical user: deactivation, deletion and permission changes apply on the very next command.
        if (session.closing() || !session.user || session.user->systemOnly() || !session.user->authorizing())
            return CommandAuthDecision::Deny;
        // design/cloud/relay.md: a relayed browser has at most its user's rights, narrowed to reading.
        if (const auto& peer = session.devicePeer(); peer && peer->readOnly() && !isRelayedReadCommand(command))
            return CommandAuthDecision::DenyReadOnly;
        // Scoped devices: within its scope, and never pairing, approvals, key custody or connectors.
        if (const auto& peer = session.devicePeer(); peer && peer->scoped() && !scopedDeviceMayRun(command, peer->scope))
            return CommandAuthDecision::DenyScope;
        // A device never speaks for a linked server: the peer wire set and a link's pairing are servers' own.
        if (isPeerPairCommand(command) || isPeerWireCommand(command)) return CommandAuthDecision::Deny;
        // No password sign-in, refresh tokens or account creation through a device; a device signs out by being
        // unpaired (device.revoke).
        if (isSessionLifecycleCommand(command) && command != "auth.isAuthenticated") return CommandAuthDecision::Deny;
        if (command == "auth.register") return CommandAuthDecision::Deny;
        // #361: a device never answers an approval request (its own or another device's): a person does, in the web
        // console. (The handlers refuse it too.)
        if (command.starts_with("auth.approval.")) return CommandAuthDecision::Deny;
        if (isPublicShareCommand(command) || isPackageVisitorCommand(command) || isShareFilesystemCommand(command) ||
            isShareDownloadCommand(command) || isSharePreviewCommand(command) || isShareUploadCommand(command))
            return CommandAuthDecision::Deny;
        return CommandAuthDecision::Allow;
    }
    if (isDevicePairCommand(command) || isDeviceOnlyCommand(command) || isPeerPairCommand(command) ||
        isPeerWireCommand(command))
        return CommandAuthDecision::Deny;

    if (session.isSharePending()) {
        return isPublicShareCommand(command) || isPackageVisitorCommand(command) ? CommandAuthDecision::Allow
                                                                                 : CommandAuthDecision::Deny;
    }

    if (session.isShareMode()) {
        return isShareModeCommand(command) ? CommandAuthDecision::Allow : CommandAuthDecision::Deny;
    }

    // #357: pending-MFA. A correct password and a factor still owed: not signed in (no user, no token, no row), and
    // only the exact allowlist of auth/mfa/Pending.hpp runs (auth.login and meta.hello included in what doesn't).
    if (const auto pending = session.mfa().pendingKind(); pending && !session.user)
        return auth::mfa::pendingAllows(*pending, command) ? CommandAuthDecision::Allow : CommandAuthDecision::Deny;

    if (session.user) {
        // The session holds the canonical user: a deactivation or deletion is seen here on the very next command.
        if (session.user->systemOnly() || !session.user->authorizing()) return CommandAuthDecision::Deny;

        if (isPublicShareCommand(command) ||
            isPackageVisitorCommand(command) ||
            isShareFilesystemCommand(command) ||
            isShareDownloadCommand(command) ||
            isSharePreviewCommand(command) ||
            isShareUploadCommand(command))
            return CommandAuthDecision::Deny;
        if (isSessionLifecycleCommand(command)) return CommandAuthDecision::Allow;
        return CommandAuthDecision::RequireHumanAuth;
    }

    if (isSessionLifecycleCommand(command) || isPublicShareCommand(command) || isPackageVisitorCommand(command))
        return CommandAuthDecision::Allow;
    return CommandAuthDecision::Deny;
}

void Router::routeMessage(json&& msg, const SessionPtr& session) {
    // Taken before anything can move `msg`: a fault answers the request's own command with its requestId.
    std::string faultCommand = msg.is_object() && msg.contains("command") && msg.at("command").is_string()
                                   ? msg.at("command").get<std::string>()
                                   : std::string("error");
    json faultRequest{{"requestId", envelope::requestId(msg)}};
    try {
        if (!session) {
            log::Registry::ws()->error("[Router] Cannot route message: session is null");
            return;
        }

        // The redacted copy is a second message in memory: only made for a line that is written.
        if (const auto logger = log::Registry::ws(); logger->should_log(spdlog::level::debug))
            logger->debug("[Router] Routing message: {}", redactForLog(msg).dump());

        if (const auto problem = envelope::problem(msg)) throw std::invalid_argument(*problem);
        auto command = msg.at("command").get<std::string>();
        const auto token = msg.find("token");
        const std::string accessToken = token != msg.end() && token->is_string() ? token->get<std::string>() : "";

        const auto decision = classifyCommand(command, *session);

        if (decision == CommandAuthDecision::DenyDeviceUnknown) {
            logRefusal(fmt::format("Unpaired device asked for {} from client {}", commandForLog(command),
                                   refusalClient(*session)),
                       "", fmt::format(" (command: {})", printableCommand(command)));
            Response(std::move(command), std::move(msg), Status::ERROR, json{{"code", "device_unknown"}},
                     "This device is not paired with this node.")(session);
            return;
        }

        if (decision == CommandAuthDecision::DenyReadOnly) {
            logRefusal(fmt::format("Relayed device asked for {} from client {}", commandForLog(command),
                                   refusalClient(*session)),
                       "", fmt::format(" (command: {})", printableCommand(command)));
            Response(std::move(command), std::move(msg), Status::ERROR, json{{"code", "relay_read_only"}},
                     "A session through Vaulthalla Cloud can only browse and download.")(session);
            return;
        }

        if (decision == CommandAuthDecision::DenyScope) {
            const auto& peer = session->devicePeer();
            const auto scope = peer ? peer->scope : std::string("read");
            const auto effect = ::vh::contract::ws::effectOf(command);
            // A security signal, recorded in the trail (throttled per device, with a count of what was skipped).
            if (peer)
                ::vh::device::scope_audit::refused(*peer, session->user, "ws", command,
                                                   effect ? std::optional<std::string_view>(*effect) : std::nullopt);
            logRefusal(fmt::format("Scoped device asked for {} from client {}", commandForLog(command),
                                   refusalClient(*session)),
                       "", fmt::format(" (command: {})", printableCommand(command)));
            const auto text = isScopedDeviceForbidden(command)
                                  ? "This device has limited access (" + scope + "): it can't do this."
                                  : "This device is limited to " + scope + " access, and this needs " +
                                        effect.value_or("more") + ".";
            Response(std::move(command), std::move(msg), Status::ERROR,
                     json{{"code", "device_scope"}, {"scope", scope}, {"effect", effect ? json(*effect) : json(nullptr)}},
                     text)(session);
            return;
        }

        if (decision == CommandAuthDecision::Deny ||
            (decision == CommandAuthDecision::RequireHumanAuth &&
             !runtime::Deps::get().sessionManager->validate(session, accessToken))) {
            logRefusal(fmt::format("Unauthorized access attempt for {} from client {}",
                                   commandForLog(command), refusalClient(*session)),
                       "", fmt::format(" (command: {})", printableCommand(command)));
            Response::UNAUTHORIZED(std::move(command), std::move(msg))(session);
            return;
        }

        const auto rateLimit = shareRateLimit().check(command, msg, *session);
        if (!rateLimit.allowed) {
            // The limiter covers auth.login and the lockbox page as well as share traffic: say "share" only for share
            // traffic.
            const bool shareTraffic = command.starts_with("share.") || isPackageVisitorCommand(command) ||
                                      session->isShareMode();
            const bool lockboxTraffic = session->isLockboxPublic();
            logRefusal(fmt::format("{} '{}' for client {}",
                                   shareTraffic ? "Share rate limited" : lockboxTraffic ? "Lockbox rate limited" : "Rate limited",
                                   command, refusalClient(*session)),
                       fmt::format(" (retry in {}s)", rateLimit.retry_after.count()), "");
            Response::ERROR(std::move(command), std::move(msg),
                            "Rate limit exceeded. Try again in " + std::to_string(rateLimit.retry_after.count()) +
                            "s.")(session);
            return;
        }

        // Everything a paired device does is attributed to it: audit lines written while its command runs carry the
        // device id (the actor stays its user, for RBAC as for the log).
        std::optional<log::AuditOrigin> origin;
        if (const auto& peer = session->devicePeer(); peer && peer->paired()) {
            ::vh::device::touch(*peer);
            origin.emplace(::vh::device::auditOrigin(*peer));
            log::Registry::ws()->debug("[Router] device {} ({}) runs {}", peer->shortId(),
                                       session->user ? session->user->name() : std::string{"-"},
                                       commandForLog(command));
        }

        // #359: who is asking, for the step-up check in the operations this command runs (auth/stepup/StepUp.hpp).
        const auth::stepup::Scope stepUpScope(session);
        if (handlers_.contains(command)) handlers_[command](std::move(msg), session);
        else {
            log::Registry::ws()->warn("[Router] Unknown command: {}", printableCommand(command));
            unknownCommand(std::move(command), std::move(msg))(session);
        }
    } catch (const std::exception& e) {
        log::Registry::ws()->error("[Router] Error routing message: {}", e.what());
        if (session) Response::INTERNAL_ERROR(std::move(faultCommand), std::move(faultRequest), e.what())(session);
    }
}

}
