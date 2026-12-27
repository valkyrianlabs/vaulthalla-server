#pragma once

#include "sync/model/Baseline.hpp"
#include "storage/Fwd.hpp"
#include "vault/model/RemoteRef.hpp"

#include <filesystem>

namespace vh::sync::tasks {

// After a successful transfer with a remote: what both sides now agree on (#187). Best effort: a failed write
// is logged and the transfer still counts; the next pass that sees the two sides agree writes it again.
void recordBaseline(vault::model::RemoteRef remote, const model::Baseline& baseline) noexcept;
// The same for the file at that path of the vault: where names can be read its object is there too (Baseline::object_key).
[[nodiscard]] model::Baseline at(const storage::CloudEngine& engine, model::Baseline baseline, const std::filesystem::path& path);

}
