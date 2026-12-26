#pragma once

#include "ops/Actor.hpp"
#include "storage/Fwd.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace vh::ops {

// Which paths of a vault a person may know about (filesystem Lookup, rbac/fs/Visibility.hpp), asked for things that are
// only named: a change in the journal, a file of a sync pass. Judged on a stand-in entry of its type at its path, since
// what is named may be gone.
class PathVisibility {
public:
    PathVisibility(Actor actor, std::shared_ptr<storage::Engine> engine);

    // The person sees every entry of the vault: sees() is true for all of them.
    [[nodiscard]] bool whole() const noexcept { return whole_; }
    [[nodiscard]] bool sees(std::string_view entryType, uint32_t entryId, std::optional<uint32_t> parentId,
                            const std::string& path) const;

private:
    Actor actor_;
    std::shared_ptr<storage::Engine> engine_;
    bool whole_{false};
};

}
