#pragma once

#include "preview/contract/Plan.hpp"
#include "storage/Fwd.hpp"

#include <cstdint>
#include <string_view>
#include <vector>

// Stills made by a sandboxed helper instead of an in-process decode: a video's poster frame and a camera RAW's
// embedded preview (or half-size decode). The helper's image (JPEG or binary PPM) then goes through the ordinary
// render path (decode, orient, fit, encode, cache), so thumbnails and large renders of these files are served by the
// same routes as photos. Nothing here links libav or LibRaw: the helpers are separate executables (core/tools)
// run by preview::derive::Runner under its rlimits, with their own Landlock and seccomp confinement.
namespace vh::preview::render {

// The helper binary a still comes from; empty when it is decoded in process (or the plan has none).
[[nodiscard]] std::string_view stillHelper(contract::StillSource source);

// Whether a still of this source can be made on this host now: in-process decodes always; helper stills when the
// helper is installed and trusted and has not refused to run for want of its sandbox in the last few minutes.
// Cheap enough per request (a few stat calls).
[[nodiscard]] bool stillAvailable(contract::StillSource source);

struct HelperStill {
    std::vector<uint8_t> image;   // JPEG or binary PPM (P6), as the helper wrote it
    int orientation = 1;          // EXIF orientation still to apply (RAW previews are stored as the sensor saw them)
};

// Runs the still's helper over `input` for a still whose longest edge should reach `size` pixels. Throws
// ConverterUnavailable (helper missing, untrusted or unconfined), InvalidInput or LimitExceeded (a property of this
// file: callers remember it), the reader's exceptions (storage::ContentUnavailable, storage::IntegrityError), and
// std::runtime_error for anything transient (cancelled, protocol trouble, internal helper errors).
[[nodiscard]] HelperStill runStillHelper(contract::StillSource source, storage::PlaintextReader& input, uint32_t size);

// Test hook: forget that a helper refused to run unconfined.
void resetStillHelperStateForTesting();

}
