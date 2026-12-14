#pragma once

#include "fs/Fwd.hpp"
#include "preview/contract/Plan.hpp"

namespace vh::preview {

// The preview plan of a stored file (contract::classify): by its name, or its path's file name when it has none, and
// the MIME type sniffed when it was written.
[[nodiscard]] contract::PreviewPlan planFor(const fs::model::File& file);

}
