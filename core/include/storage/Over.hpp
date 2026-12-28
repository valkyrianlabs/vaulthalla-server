#pragma once

#include <optional>
#include <string>

namespace vh::storage {

// What an upload may take the place of, in a bucket whose files have readable names, where somebody else may write too: an
// object with this ETag ("": an object, of which it isn't known); nullopt: nothing. (CloudEngine::upload)
struct Over {
    std::optional<std::string> etag;
};

}
