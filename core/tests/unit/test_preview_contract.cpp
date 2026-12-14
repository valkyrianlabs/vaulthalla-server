// The preview contract's own rules (preview/contract): thumbnail and render sizes, and the still photo-details reader
// with a caller-supplied header reader. DB-free, no files, no helpers. Classification and the Exif parser are covered
// in test_preview_stills.cpp and test_preview_photo_meta.cpp.
#include "config/Config.hpp"
#include "preview/contract/PhotoMeta.hpp"
#include "preview/contract/Thumbnails.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace vh::preview::contract::test_contract {

namespace {

TEST(PreviewContractSizes, TheConfigDefaultIsTheContractsSet) {
    EXPECT_EQ(std::vector<uint32_t>(kDefaultThumbnailSizes.begin(), kDefaultThumbnailSizes.end()),
              (std::vector<uint32_t>{128, 256, 512}));
    const config::ThumbnailsConfig defaults;
    EXPECT_EQ(std::vector<uint32_t>(defaults.sizes.begin(), defaults.sizes.end()),
              std::vector<uint32_t>(kDefaultThumbnailSizes.begin(), kDefaultThumbnailSizes.end()));
}

TEST(PreviewContractSizes, RenderSizesAreClampedAndDefaulted) {
    EXPECT_EQ(normalizeRenderSize(0), kDefaultRenderSize);
    EXPECT_EQ(kDefaultRenderSize, 1024u);
    EXPECT_EQ(normalizeRenderSize(1), 16u);
    EXPECT_EQ(normalizeRenderSize(300), 300u);
    EXPECT_EQ(normalizeRenderSize(2048), 2048u);
    EXPECT_EQ(normalizeRenderSize(4096), 2048u);
}

TEST(PreviewContractSizes, ConfiguredSetsKeepOnlyUsableSizesAscending) {
    const std::vector<unsigned int> configured{512, 8, 128, 4096, 256, 128, 16, 2048, 2049};
    EXPECT_EQ(usableThumbnailSizes(configured), (std::vector<uint32_t>{16, 128, 256, 512, 2048}));
    EXPECT_TRUE(usableThumbnailSizes(std::vector<unsigned int>{}).empty());
}

TEST(PreviewContractSizes, TheNearestKeptSizeWinsAndTiesGoUp) {
    const std::vector<unsigned int> sizes{512, 128, 256};   // any order
    EXPECT_EQ(nearestThumbnailSize(sizes, 1), 128u);
    EXPECT_EQ(nearestThumbnailSize(sizes, 128), 128u);
    EXPECT_EQ(nearestThumbnailSize(sizes, 192), 256u);   // a tie
    EXPECT_EQ(nearestThumbnailSize(sizes, 300), 256u);
    EXPECT_EQ(nearestThumbnailSize(sizes, 384), 512u);   // a tie
    EXPECT_EQ(nearestThumbnailSize(sizes, 100'000), 512u);
}

using Bytes = std::vector<uint8_t>;

TEST(PreviewContractPhotoMeta, OtherStillsAreSizedByTheCallersReader) {
    const Bytes notJpeg{'P', '6', '\n'};
    const auto sized = readStillPhotoMeta(notJpeg, [](const std::span<const uint8_t> header) {
        EXPECT_EQ(header.size(), 3u);
        return std::optional<std::pair<uint32_t, uint32_t>>{{640, 480}};
    });
    EXPECT_EQ(sized.failure, PhotoMetaFailure::None);
    EXPECT_EQ(sized.meta.width, 640u);
    EXPECT_EQ(sized.meta.height, 480u);

    const auto unsized = readStillPhotoMeta(notJpeg, nullptr);
    EXPECT_EQ(unsized.failure, PhotoMetaFailure::UnsupportedImage);
    EXPECT_EQ(describe(unsized.failure), "Unsupported or invalid image");
}

TEST(PreviewContractPhotoMeta, AJpegWithoutAFrameHeaderHasNoDetails) {
    bool asked = false;
    const auto read = readStillPhotoMeta(Bytes{0xFF, 0xD8, 0xFF, 0xD9}, [&asked](std::span<const uint8_t>) {
        asked = true;
        return std::optional<std::pair<uint32_t, uint32_t>>{};
    });
    EXPECT_FALSE(asked);   // a JPEG is never handed to the caller's reader
    EXPECT_EQ(read.failure, PhotoMetaFailure::JpegWithoutFrameHeader);
    EXPECT_EQ(describe(read.failure), "JPEG without a frame header");
}

}

}
