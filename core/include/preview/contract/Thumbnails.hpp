#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <vector>

// Thumbnail and render sizes (pixels on the long side), whoever renders them. A node's set is configurable
// (caching.thumbnails.sizes); the default below is what it keeps unless told otherwise, and what clients ask for.
namespace vh::preview::contract {

// The thumbnail sizes kept by default (caching.thumbnails.sizes), ascending.
inline constexpr std::array<uint32_t, 3> kDefaultThumbnailSizes{128, 256, 512};

// Any render (a thumbnail or a large render) is between these, inclusive.
inline constexpr uint32_t kMinRenderSize = 16;
inline constexpr uint32_t kMaxRenderSize = 2048;
// The size of a render asked for without one (size 0 or absent).
inline constexpr uint32_t kDefaultRenderSize = 1024;

// A requested render size made valid: 0 means kDefaultRenderSize, anything else is clamped into
// [kMinRenderSize, kMaxRenderSize].
[[nodiscard]] uint32_t normalizeRenderSize(uint32_t requested);

// The thumbnail sizes that are made from a configured set: those outside [kMinRenderSize, kMaxRenderSize] are
// ignored, the rest ascending without duplicates.
[[nodiscard]] std::vector<uint32_t> usableThumbnailSizes(std::span<const unsigned int> configured);

// The size of `sizes` closest to `requested` (ties go to the larger one); `sizes` must not be empty.
[[nodiscard]] uint32_t nearestThumbnailSize(std::span<const unsigned int> sizes, uint32_t requested);

}
