#pragma once

#include "ops/Error.hpp"
#include "vault/Remotes.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>

namespace vh::protocols::ws::handler {

// The optional `remote_id` of a request about one of a vault's buckets.
inline ::vh::vault::remotes::Selector remoteFromPayload(const nlohmann::json& payload) {
    if (!payload.is_object() || !payload.contains("remote_id") || payload.at("remote_id").is_null()) return {};
    const auto& id = payload.at("remote_id");
    if (!id.is_number_unsigned() || id.get<uint64_t>() == 0 || id.get<uint64_t>() > UINT32_MAX)
        throw ops::Invalid("remote_id must be a positive integer");
    return id.get<uint32_t>();
}

}
