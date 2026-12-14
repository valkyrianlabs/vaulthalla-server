#include "preview/contract/Thumbnails.hpp"

#include <algorithm>

namespace vh::preview::contract {

uint32_t normalizeRenderSize(const uint32_t requested) {
    if (requested == 0) return kDefaultRenderSize;
    return std::clamp<uint32_t>(requested, kMinRenderSize, kMaxRenderSize);
}

std::vector<uint32_t> usableThumbnailSizes(const std::span<const unsigned int> configured) {
    std::vector<uint32_t> sizes;
    sizes.reserve(configured.size());
    for (const auto s : configured)
        if (s >= kMinRenderSize && s <= kMaxRenderSize) sizes.push_back(s);
    std::ranges::sort(sizes);
    sizes.erase(std::unique(sizes.begin(), sizes.end()), sizes.end());
    return sizes;
}

uint32_t nearestThumbnailSize(const std::span<const unsigned int> sizes, const uint32_t requested) {
    std::vector<uint32_t> sorted(sizes.begin(), sizes.end());
    std::ranges::sort(sorted);
    auto best = sorted.front();
    for (const auto candidate : sorted) {
        const auto d = candidate > requested ? candidate - requested : requested - candidate;
        const auto bd = best > requested ? best - requested : requested - best;
        if (d < bd || (d == bd && candidate > best)) best = candidate;
    }
    return best;
}

}
