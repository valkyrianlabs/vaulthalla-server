#pragma once

#include "sync/model/Baseline.hpp"
#include "vault/model/RemoteRef.hpp"

namespace vh::sync::tasks {

// After a successful transfer with a remote: what both sides now agree on (#187). Best effort: a failed write
// is logged and the transfer still counts; the next pass that sees the two sides agree writes it again.
void recordBaseline(vault::model::RemoteRef remote, const model::Baseline& baseline) noexcept;

}
