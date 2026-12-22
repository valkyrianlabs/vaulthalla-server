#pragma once

#include <compare>
#include <cstdint>

namespace vh::vault::model {

// One remote (bucket) of a vault: the vault and its vault_remote row (migration 203). Every query on state that
// describes a bucket takes one, so passing a vault id where a bucket has to be named doesn't compile.
struct RemoteRef {
    uint32_t vault_id{};
    uint32_t id{};

    auto operator<=>(const RemoteRef&) const = default;
};

}

namespace vh::db::query {
using ::vh::vault::model::RemoteRef;
}
