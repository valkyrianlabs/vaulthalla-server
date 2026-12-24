#pragma once

#include <functional>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>
#include "protocols/ws/Fwd.hpp"
#include "protocols/ws/RefusalLogThrottle.hpp"
#include "protocols/ws/model/Response.hpp"

namespace vh::protocols::ws {

using json = nlohmann::json;

class Router {
  public:
    // DenyDeviceUnknown: a pairing-only connection on the device listener asked for anything but pairing; it is
    // answered ERROR with data.code "device_unknown" (the same for unknown and revoked keys: no oracle).
    // DenyReadOnly: a relayed (Vaulthalla Cloud) device session asked for a command outside the read-only set; it is
    // answered ERROR with data.code "relay_read_only".
    // DenyScope: a scoped device's session asked for a command above its scope (the contract's per-command effect),
    // of unknown effect, or one a scoped device never runs (isScopedDeviceForbidden).
    enum class CommandAuthDecision { Allow, RequireHumanAuth, Deny, DenyDeviceUnknown, DenyReadOnly, DenyScope };

    using SessionPtr = std::shared_ptr<Session>;
    using Handler = std::function<void(json&&, const SessionPtr&)>;

    using RawWsHandler = std::function<json(const json&, const SessionPtr&)>;
    using RawPayloadHandler = std::function<json(const json&, const SessionPtr&)>;
    using RawPayloadHandlerOnly = std::function<json(const json&)>;
    using RawHandlerWithToken = std::function<json(const std::string&, const SessionPtr&)>;
    using RawSessionOnly = std::function<json(const SessionPtr&)>;
    using RawEmpty = std::function<json()>;

    void registerWs(const std::string& cmd, RawWsHandler fn);
    void registerPayload(const std::string& cmd, RawPayloadHandler fn);
    void registerPayloadOnly(const std::string& cmd, RawPayloadHandlerOnly fn);
    void registerHandlerWithToken(const std::string& cmd, RawHandlerWithToken fn);
    void registerSessionOnlyHandler(const std::string& cmd, RawSessionOnly fn);
    void registerEmptyHandler(const std::string& cmd, RawEmpty fn);

    void registerHandler(const std::string& cmd, Handler h);

    void routeMessage(json&& msg, const SessionPtr& session);

    // Whether a handler is registered for `command` (the ws contract test checks the usage book against it).
    [[nodiscard]] bool hasHandler(const std::string& command) const { return handlers_.contains(command); }

    // Every registered command name, sorted (the ws contract test checks each one has a usage book entry).
    [[nodiscard]] std::vector<std::string> commands() const;

    [[nodiscard]] static bool isPublicShareCommand(std::string_view command);
    // package.public.*: what the page of a package's recipient asks, on a socket nobody is signed in on.
    [[nodiscard]] static bool isPackageVisitorCommand(std::string_view command);
    [[nodiscard]] static bool isShareFilesystemCommand(std::string_view command);
    [[nodiscard]] static bool isShareDownloadCommand(std::string_view command);
    [[nodiscard]] static bool isSharePreviewCommand(std::string_view command);
    [[nodiscard]] static bool isShareUploadCommand(std::string_view command);
    [[nodiscard]] static bool isShareModeCommand(std::string_view command);
    [[nodiscard]] static bool isAuthenticatedShareManagementCommand(std::string_view command);
    // design/core/lockbox.md: lockbox.public.open and lockbox.public.submit, all a /ws/lockbox (LockboxPublic) session
    // may run, and never run by any other session.
    [[nodiscard]] static bool isLockboxPublicCommand(std::string_view command);
    // The whole lockbox.* family: kept from every agent surface (scoped devices here, the MCP catalog in core/usage).
    [[nodiscard]] static bool isLockboxCommand(std::string_view command);
    // device.pair.*: a device's side of pairing (pairing-only connections; a paired device may ask too).
    [[nodiscard]] static bool isDevicePairCommand(std::string_view command);
    // Commands only a paired device's own session may run (device.identity.rotate, device.server.identity).
    [[nodiscard]] static bool isDeviceOnlyCommand(std::string_view command);
    // design/peers/link.md: a link's pairing, sent by the dialling server on a pairing-only connection.
    [[nodiscard]] static bool isPeerPairCommand(std::string_view command);
    // design/peers/link.md: all a linked server's session may run (with meta.hello and meta.contract.get): peer.hello,
    // peer.ping, peer.prices.artifact, peer.endpoints, peer.identity.rotate, peer.unlinked and the mirror commands.
    [[nodiscard]] static bool isPeerWireCommand(std::string_view command);
    // design/cloud/relay.md, wave 2: everything a device session that came through the relay, or a device paired
    // through it, may run: browsing, metadata, downloads and the change feed. An allowlist: a command added later is
    // refused there until it is added here on purpose (UsageContract walks every registered command).
    [[nodiscard]] static bool isRelayedReadCommand(std::string_view command);
    // Scoped devices (design/core/mcp-remote-signin.md): what one never runs whatever its scope: pairing
    // (device.pair*), approvals (device.approval.*), key-backup grants, key export and import, remote connectors,
    // linked servers (peer.*), lockboxes (lockbox.*) and scope changes. device.revoke of another device is refused by ops::devices (it needs
    // the payload).
    [[nodiscard]] static bool isScopedDeviceForbidden(std::string_view command);
    // Whether a scoped device whose scope is `scope` may run `command` (its effect within the scope, and not forbidden).
    [[nodiscard]] static bool scopedDeviceMayRun(std::string_view command, std::string_view scope);
    [[nodiscard]] static CommandAuthDecision classifyCommand(std::string_view command, const Session& session);
    // The answer to a command no handler is registered for, once the session may run it (web and device sessions;
    // pairing-only ones get device_unknown first): ERROR "Unknown command" with data.code "unknown_command".
    [[nodiscard]] static model::Response unknownCommand(std::string&& command, json&& msg);

    // ---------------------------
    // Member-function-pointer overloads
    // ---------------------------

    // Payload: json Obj::method(const json&, const SessionPtr&)
    template <class Obj>
    void registerPayload(std::string cmd, Obj* obj, json (Obj::*mf)(const json&, const SessionPtr&)) {
        registerPayload(
            std::move(cmd),
            [obj, mf](const json& payload, const SessionPtr& session) {
                return (obj->*mf)(payload, session);
            });
    }

    // Payload: json Obj::method(const json&, const SessionPtr&) const
    template <class Obj>
    void registerPayload(std::string cmd, const Obj* obj, json (Obj::*mf)(const json&, const SessionPtr&) const) {
        registerPayload(
            std::move(cmd),
            [obj, mf](const json& payload, const SessionPtr& session) {
                return (obj->*mf)(payload, session);
            });
    }

    template <class Obj>
    void registerPayloadOnly(std::string cmd, Obj* obj, json (Obj::*mf)(const json&)) {
        registerPayloadOnly(
            std::move(cmd),
            [obj, mf](const json& payload) {
                return (obj->*mf)(payload);
            });
    }

    template <class Obj>
    void registerPayloadOnly(std::string cmd, const Obj* obj, json (Obj::*mf)(const json&) const) {
        registerPayloadOnly(
            std::move(cmd),
            [obj, mf](const json& payload) {
                return (obj->*mf)(payload);
            });
    }

    // Token: json Obj::method(const std::string&, const SessionPtr&)
    template <class Obj>
    void registerHandlerWithToken(std::string cmd, Obj* obj, json (Obj::*mf)(const std::string&, const SessionPtr&)) {
        registerHandlerWithToken(
            std::move(cmd),
            [obj, mf](const std::string& token, const SessionPtr& session) {
                return (obj->*mf)(token, session);
            });
    }

    // Token: json Obj::method(const std::string&, const SessionPtr&) const
    template <class Obj>
    void registerHandlerWithToken(std::string cmd, const Obj* obj, json (Obj::*mf)(const std::string&, const SessionPtr&) const) {
        registerHandlerWithToken(
            std::move(cmd),
            [obj, mf](const std::string& token, const SessionPtr& session) {
                return (obj->*mf)(token, session);
            });
    }

    // Session-only: json Obj::method(const SessionPtr&)
    template <class Obj>
    void registerSessionOnlyHandler(std::string cmd, Obj* obj, json (Obj::*mf)(const SessionPtr&)) {
        registerSessionOnlyHandler(
            std::move(cmd),
            [obj, mf](const SessionPtr& session) {
                return (obj->*mf)(session);
            });
    }

    // Session-only: json Obj::method(const SessionPtr&) const
    template <class Obj>
    void registerSessionOnlyHandler(std::string cmd, const Obj* obj, json (Obj::*mf)(const SessionPtr&) const) {
        registerSessionOnlyHandler(
            std::move(cmd),
            [obj, mf](const SessionPtr& session) {
                return (obj->*mf)(session);
            });
    }

    // Empty: json Obj::method()
    template <class Obj>
    void registerEmptyHandler(std::string cmd, Obj* obj, json (Obj::*mf)()) {
        registerEmptyHandler(
            std::move(cmd),
            [obj, mf]() {
                return (obj->*mf)();
            });
    }

    // Empty: json Obj::method() const
    template <class Obj>
    void registerEmptyHandler(std::string cmd, const Obj* obj, json (Obj::*mf)() const) {
        registerEmptyHandler(
            std::move(cmd),
            [obj, mf]() {
                return (obj->*mf)();
            });
    }

    // ---------------------------
    // Static / free-function overloads
    // ---------------------------

    void registerWs(const std::string& cmd, json (*fn)(const json&, const SessionPtr&)) {
        registerWs(cmd, RawWsHandler{
            [fn](const json& req, const SessionPtr& session) {
                return fn(req, session);
            }});
    }

    void registerPayload(const std::string& cmd, json (*fn)(const json&, const SessionPtr&)) {
        registerPayload(cmd, RawPayloadHandler{
            [fn](const json& payload, const SessionPtr& session) {
                return fn(payload, session);
            }});
    }

    void registerPayloadOnly(const std::string& cmd, json (*fn)(const json&)) {
        registerPayloadOnly(cmd, RawPayloadHandlerOnly{
            [fn](const json& payload) {
                return fn(payload);
            }});
    }

    void registerHandlerWithToken(const std::string& cmd, json (*fn)(const std::string&, const SessionPtr&)) {
        registerHandlerWithToken(cmd, RawHandlerWithToken{
            [fn](const std::string& token, const SessionPtr& session) {
                return fn(token, session);
            }});
    }

    void registerSessionOnlyHandler(const std::string& cmd, json (*fn)(const SessionPtr&)) {
        registerSessionOnlyHandler(cmd, RawSessionOnly{
            [fn](const SessionPtr& session) {
                return fn(session);
            }});
    }

    void registerEmptyHandler(const std::string& cmd, json (*fn)()) {
        registerEmptyHandler(cmd, RawEmpty{
            [fn]() {
                return fn();
            }});
    }

  private:
    // Refusals (unauthorized, rate limited) log at debug per request, and at warning once per client/command
    // window with a suppressed-count summary (#135). `detail` (client-supplied text) only reaches the debug line.
    void logRefusal(const std::string& label, std::string_view suffix, std::string_view detail);
    [[nodiscard]] std::string commandForLog(std::string_view command) const;

    std::unordered_map<std::string, Handler> handlers_;
    RefusalLogThrottle refusalLog_;
};

}
