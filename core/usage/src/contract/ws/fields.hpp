#pragma once

// Builders for the ws command book (internal to core/usage/src/contract/ws/*.cpp).

#include "Contract.hpp"

#include <chrono>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace vh::contract::ws::detail {

inline WsField str(std::string name) { return {.name = std::move(name), .types = {"string"}}; }

inline WsField uinteger(std::string name) { return {.name = std::move(name), .types = {"integer"}, .minimum = 0}; }

inline WsField boolean(std::string name) { return {.name = std::move(name), .types = {"boolean"}}; }

inline WsField object(std::string name, std::string model = {}, std::vector<WsField> fields = {}) {
    return {.name = std::move(name), .types = {"object"}, .fields = std::move(fields), .model = std::move(model)};
}

inline WsField objectArray(std::string name, std::string model, std::vector<WsField> fields = {}) {
    return {.name = std::move(name), .types = {"array"}, .items = "object", .fields = std::move(fields),
            .model = std::move(model)};
}

inline WsField strArray(std::string name, std::vector<std::string> itemEnum = {}) {
    return {.name = std::move(name), .types = {"array"}, .items = "string", .item_enum = std::move(itemEnum)};
}

inline WsField anyOf(std::string name, std::vector<std::string> types) {
    return {.name = std::move(name), .types = std::move(types)};
}

// A nameless alternative of a union (WsField::one_of).
inline WsField alt(std::vector<std::string> types) { return {.types = std::move(types)}; }

// An object used as a map: arbitrary keys, each value shaped like `value` (its name is ignored).
inline WsField mapOf(std::string name, WsField value) {
    return {.name = std::move(name), .types = {"object"}, .values = {std::move(value)}};
}

// An array whose elements `items` can't describe (arrays, unions, nullable elements).
inline WsField arrayOf(std::string name, WsField element) {
    return {.name = std::move(name), .types = {"array"}, .element = {std::move(element)}};
}

inline WsField integer(std::string name) { return {.name = std::move(name), .types = {"integer"}}; }

inline WsField number(std::string name) { return {.name = std::move(name), .types = {"number"}}; }

inline WsField intArray(std::string name) { return {.name = std::move(name), .types = {"array"}, .items = "integer"}; }

// Common shapes.
inline WsField vaultId() { return uinteger("vault_id").gen(gen::ref("vault", {"id"})).desc("Vault id."); }

// Which of a vault's buckets (vault::remotes::resolve). Never needed with one.
inline WsField remoteId() {
    return uinteger("remote_id").opt().nullable().desc("One of the vault's remotes (vault.remote.list).");
}

inline WsField vaultPath(std::string name) {
    return str(std::move(name)).gen(gen::path("/{a}{a}{a}{9}")).desc("Vault-relative path (\"/docs/a.txt\").");
}

inline constexpr std::chrono::milliseconds kDefaultTimeout{15'000};

// The refusal kinds every ops::-backed handler can produce through handler_templates.hpp.
inline std::vector<std::string> opsRefusals() { return {"denied", "invalid", "not_found", "conflict", "unauthorized"}; }

// setup_guide.status (deploy/psql/213_setup_guide.sql).
inline std::vector<std::string> setupGuideStatuses() {
    return {"new", "offered", "started", "later", "dismissed", "finished"};
}

// Where a share link or a package is to open (share.through.options).
inline WsField throughField() {
    return object("through", "",
                  {str("node_id").opt().nullable().desc("The linked server that hands it out; null: this one."),
                   str("address").opt().nullable().desc("One of that server's addresses; null: its first.")})
        .opt()
        .nullable()
        .desc("Where it opens (share.through.options). New and left out: this server's first address. Changing it for one that is out "
              "gives it a new link, and the old one stops working.");
}

std::vector<WsCommandUsage> authCommands();
std::vector<WsCommandUsage> fsCommands();
std::vector<WsCommandUsage> groupCommands();
std::vector<WsCommandUsage> roleCommands();
std::vector<WsCommandUsage> vaultCommands();
std::vector<WsCommandUsage> shareCommands();
std::vector<WsCommandUsage> metaCommands();
std::vector<WsCommandUsage> upstreamCommands();
std::vector<WsCommandUsage> recoveryCommands();
std::vector<WsCommandUsage> shareSessionCommands();
std::vector<WsCommandUsage> syncCommands();
std::vector<WsCommandUsage> apiKeyCommands();
std::vector<WsCommandUsage> permissionCommands();
std::vector<WsCommandUsage> statsCommands();
std::vector<WsCommandUsage> dashboardCommands();
std::vector<WsCommandUsage> s3GatewayCommands();
std::vector<WsCommandUsage> pricingCommands();
std::vector<WsCommandUsage> settingsCommands();
std::vector<WsCommandUsage> auditCommands();
std::vector<WsCommandUsage> healthCommands();
std::vector<WsCommandUsage> diagFixCommands();   // diag.cpp
std::vector<WsCommandUsage> trashCommands();
std::vector<WsCommandUsage> emailCommands();
std::vector<WsCommandUsage> deviceCommands();
std::vector<WsCommandUsage> peerCommands();
std::vector<WsCommandUsage> mirrorCommands();
std::vector<WsCommandUsage> mirrorFollowCommands();
std::vector<WsCommandUsage> mirrorLeaveCommands();
std::vector<WsCommandUsage> mirrorRelinkCommands();
std::vector<WsCommandUsage> vaultKeyCommands();
std::vector<WsCommandUsage> lockboxCommands();
std::vector<WsCommandUsage> packageCommands();
std::vector<WsCommandUsage> opaqueVaultCommands();
std::vector<WsCommandUsage> opaqueMirrorCommands();

}
