#pragma once

#include "preview/contract/PhotoMeta.hpp"
#include "preview/contract/Thumbnails.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

// Lossy server-side rendering (images and PDF pages -> JPEG), bounded against hostile input: every decode is
// preceded by a header check against the pixel cap, JPEGs decode at the smallest DCT scale that still covers the
// target size, PDF rendering is serialized behind one process-wide lock (PDFium is not thread-safe), and nothing
// touches the disk.
namespace vh::preview::render {

struct Limits {
    uint64_t maxSourceBytes{512ull * 1024 * 1024};
    uint64_t maxPixels{100'000'000};   // decoded RGB pixels
    uint32_t maxDimension{contract::kMaxRenderSize};   // output edge cap
};

[[nodiscard]] Limits limitsFromConfig();

struct Raster {
    std::vector<uint8_t> rgb;  // packed RGB8
    uint32_t width{};
    uint32_t height{};
};

class InvalidInput final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};
class LimitExceeded final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};
// The helper a still needs (video poster, camera RAW) is not installed, not trusted, or refuses to run without its
// sandbox on this host: HTTP 503 converter_unavailable. Never remembered as a property of the file.
class ConverterUnavailable final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Decodes an image whose longest edge will be fit into targetMaxDim. JPEG: TurboJPEG with DCT scaling (only the
// pixels needed; the fast IDCT for thumbnail-sized targets); other formats: stb_image from memory, with any alpha
// composited over white. Throws InvalidInput / LimitExceeded.
[[nodiscard]] Raster decodeImage(std::span<const uint8_t> bytes, uint32_t targetMaxDim, const Limits& limits);

// Renders one PDF page so that its longest edge is targetMaxDim (never above limits.maxDimension). pageCount is
// set to the document's page count. Throws InvalidInput (bad document / page out of range) / LimitExceeded.
[[nodiscard]] Raster renderPdfPage(std::span<const uint8_t> bytes, uint32_t page, uint32_t targetMaxDim,
                                   const Limits& limits, uint32_t& pageCount);

// The EXIF orientation of a JPEG (tag 0x0112 in IFD0 of its first APP1 Exif segment), 1-8; 1 for anything else: not a
// JPEG, no Exif, or a malformed segment. Reads untrusted bytes with the photo-details parser (contract/PhotoMeta.hpp): every
// offset and length is checked against the segment, and nothing is allocated.
[[nodiscard]] int jpegExifOrientation(std::span<const uint8_t> bytes);

// Width and height from the header of a PNG (its IHDR chunk) or an image stb_image sizes (GIF, BMP, PNM), read from
// its first bytes; nullopt when they don't parse.
[[nodiscard]] std::optional<std::pair<uint32_t, uint32_t>> imageDimensions(std::span<const uint8_t> header);

// Photo details of a still the daemon decodes itself (contract::readStillPhotoMeta): JPEG (frame header + Exif) or
// PNG, GIF, BMP and PNM sized by imageDimensions. Throws InvalidInput when the dimensions cannot be read.
[[nodiscard]] contract::PhotoMeta readPhotoMeta(const contract::ByteReader& read, uint64_t size);
[[nodiscard]] contract::PhotoMeta readPhotoMeta(std::span<const uint8_t> bytes);

// A photo original decoded in process (decodeImage), then turned upright by its EXIF orientation. Not for helper
// stills: their helper reports the orientation still to apply.
[[nodiscard]] Raster decodePhoto(std::span<const uint8_t> bytes, uint32_t targetMaxDim, const Limits& limits);

// Applies an EXIF orientation (1-8: the transform that makes the stored pixels display upright). 1 and values
// outside 1-8 return the raster unchanged.
[[nodiscard]] Raster orient(Raster&& source, int exifOrientation);

// Downscales to fit maxDim (never upscales; returns a copy when already small enough).
[[nodiscard]] Raster fit(const Raster& source, uint32_t maxDim);
// Same, without the copy when nothing has to change.
[[nodiscard]] Raster fit(Raster&& source, uint32_t maxDim);

enum class Subsampling { S444, S420 };

// Outputs up to this edge are thumbnails: chroma 4:2:0 (about a third smaller, no visible difference at that size)
// and a fast inverse DCT when decoding JPEG sources for them.
inline constexpr uint32_t kThumbnailEncodeMax = 512;

// Baseline JPEG, quality 85; 4:4:4 unless asked otherwise.
[[nodiscard]] std::vector<uint8_t> encodeJpeg(const Raster& raster, int quality = 85,
                                              Subsampling subsampling = Subsampling::S444);

// PDFium's process-wide init/teardown. Hold exactly one for as long as anything may render a PDF (the daemon's main,
// test suites); every render serializes behind the same lock as init and destroy.
class PdfiumLibrary {
public:
    PdfiumLibrary();
    ~PdfiumLibrary();
    PdfiumLibrary(const PdfiumLibrary&) = delete;
    PdfiumLibrary& operator=(const PdfiumLibrary&) = delete;
};

}
