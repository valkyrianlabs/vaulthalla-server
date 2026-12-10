#include "vault/opaque/Model.hpp"

#include <nlohmann/json.hpp>
#include <vl/keykit/uid.hpp>

namespace vh::vault::opaque {

namespace {
nlohmann::json optionalNumber(const std::optional<uint64_t>& value) {
    return value ? nlohmann::json(*value) : nlohmann::json(nullptr);
}
}

void to_json(nlohmann::json& j, const KeyOwner& owner) {
    j = {{"node_id", owner.node_id}, {"key_fingerprint", owner.key_fingerprint}};
}

void to_json(nlohmann::json& j, const Object& object) {
    j = {{"id", vl::keykit::toBase32(object.id)},
         {"seq", object.seq},
         {"size", object.size},
         {"hash", object.hash},
         {"generation", optionalNumber(object.generation)},
         {"stored_at", static_cast<int64_t>(object.stored_at)}};
}

void to_json(nlohmann::json& j, const Generation& generation) {
    j = {{"generation", generation.generation},
         {"parent_hash", generation.parent_hash ? nlohmann::json(*generation.parent_hash) : nlohmann::json(nullptr)},
         {"hash", generation.hash},
         {"size", generation.size},
         {"received_at", static_cast<int64_t>(generation.received_at)}};
}

void to_json(nlohmann::json& j, const Retention& retention) {
    j = {{"owner", retention.owner}, {"effective", retention.effective}};
}

void to_json(nlohmann::json& j, const Readout& readout) {
    j = {{"vault_id", readout.vault_id},
         {"vault_uid", vl::keykit::toBase32(readout.vault_uid)},
         {"display_name", readout.display_name},
         {"key_owner", readout.owner},
         {"storage_bytes", readout.storage_bytes},
         {"object_count", readout.object_count},
         {"staged_count", readout.staged_count},
         {"last_generation",
          readout.last_generation ? nlohmann::json(*readout.last_generation) : nlohmann::json(nullptr)},
         {"retention", readout.retention},
         {"created_at", static_cast<int64_t>(readout.created_at)},
         {"closed_at", readout.closed_at ? nlohmann::json(static_cast<int64_t>(*readout.closed_at)) : nlohmann::json(nullptr)},
         {"discard_at",
          readout.discard_at ? nlohmann::json(static_cast<int64_t>(*readout.discard_at)) : nlohmann::json(nullptr)}};
}

}
