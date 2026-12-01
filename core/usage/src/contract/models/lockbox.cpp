// ws models: Lockbox (design/core/lockbox.md). One lockbox as lockbox::Manager hands it out, serialized by
// protocols::ws::handler::lockbox::Lockboxes::lockboxJson (core/src/protocols/ws/handler/lockbox/Lockboxes.cpp).

#include "models.hpp"

namespace vh::contract::ws::detail {

std::vector<WsModel> lockboxModels() {
    std::vector<WsModel> out;

    out.push_back(model("Lockbox",
        "One lockbox (a row of migration 175 without its token material): lockbox::Lockbox via "
        "protocols::ws::handler::lockbox::Lockboxes::lockboxJson. Times are Unix seconds. Never carries the token, its "
        "hash or the sealed envelope (lockbox.collect returns that beside it).",
        {str("id"),
         uinteger("owner_id").desc("User id."),
         str("title").desc("The template's title, copied for listings."),
         str("template").opt().desc("The template exactly as authored; absent in lockbox.list (metadata only)."),
         str("template_sha256").desc("64 hex digits: SHA-256 of the template's exact bytes (bound into the envelope)."),
         str("state").oneOf({"open", "sealed", "collected", "revoked", "expired", "lost"}),
         str("opener_kind").oneOf({"device", "console"}),
         uinteger("opener_device_id").nullable().desc("device: the devices row of the session that created it."),
         str("opener_wrap").opt().desc("console: the wrapped private key, only for its owner (never in lockbox.list)."),
         str("opener_key_sha256").desc("64 hex digits: SHA-256 of the 65-byte recipient key."),
         integer("created_at"),
         integer("expires_at").desc("When the link stops working (while open)."),
         integer("sealed_at").nullable(),
         integer("sealed_until").nullable().desc("When the node wipes an uncollected envelope (lockbox.sealed_retention_days)."),
         integer("closed_at").nullable(),
         str("submitter_address").nullable().desc("The client address that sealed it (the forwarded client, not the "
                                                  "proxy)."),
         str("submitter_user_agent").nullable()}));

    return out;
}

}
