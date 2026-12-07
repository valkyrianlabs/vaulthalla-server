#pragma once

#include <nlohmann/json_fwd.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>

// Photo details (derived kind `image-meta-json`): dimensions as displayed plus a short whitelist of camera facts. The
// daemon parses JPEG Exif and still-image headers itself; camera RAWs are read by the sandboxed RAW helper (`meta`),
// whose report is checked again here. Never a location, a serial number or a person's name: only the fields below
// are ever read or kept.
namespace vh::preview::render {

struct PhotoMeta {
    uint32_t width{};    // as displayed: after the EXIF orientation
    uint32_t height{};
    std::optional<std::string> make, model, lens;
    std::optional<std::string> takenAt;   // EXIF DateTimeOriginal as written: "YYYY:MM:DD HH:MM:SS", no time zone
    std::optional<uint32_t> iso;
    std::optional<double> exposureTime;   // seconds
    std::optional<double> fNumber;
    std::optional<double> focalLengthMm;
    int orientation{1};                   // EXIF 1-8; not serialized
};

// Strings are cut to this many bytes before anything else, then reduced to printable ASCII and trimmed.
inline constexpr std::size_t kPhotoMetaMaxString = 64;

// Reads up to out.size() bytes at offset and returns the count; short only at the end of the input.
using ByteReader = std::function<std::size_t(uint64_t offset, std::span<uint8_t> out)>;

// The Exif fields of the TIFF structure that follows "Exif\0\0" in a JPEG APP1 segment: IFD0 (make, model,
// orientation) and the Exif sub-IFD it points to (exposure, aperture, ISO, focal length, lens, original date-time).
// Never throws and never allocates by a value read from the bytes: every offset and length is checked against `tiff`,
// an IFD whose entry table does not fit is ignored as a whole, strings are capped, rationals with a zero denominator
// and non-positive values are dropped. Anything malformed yields just the fields that parsed. width/height stay 0.
[[nodiscard]] PhotoMeta parseExifTiff(std::span<const uint8_t> tiff);

struct JpegScan {
    bool jpeg{false};                       // starts with SOI
    std::optional<uint32_t> width, height;  // the first frame header (SOFn), as stored
    PhotoMeta exif;                         // the first APP1 Exif segment (defaults when there is none)
};

// Walks a JPEG's marker segments up to the start of scan, reading only the segment headers, the first Exif APP1
// payload and the first frame header (a bounded number of segments; never the image data).
[[nodiscard]] JpegScan scanJpeg(const ByteReader& read, uint64_t size);
[[nodiscard]] JpegScan scanJpeg(std::span<const uint8_t> bytes);

// Photo details of a still the daemon decodes itself: JPEG (frame header + Exif, width and height swapped for
// orientations 5-8) or PNG, GIF, BMP and PNM (width and height only). Throws InvalidInput when the dimensions
// cannot be read.
[[nodiscard]] PhotoMeta readPhotoMeta(const ByteReader& read, uint64_t size);
[[nodiscard]] PhotoMeta readPhotoMeta(std::span<const uint8_t> bytes);

// The RAW helper's report (vaulthalla-preview-raw meta), re-checked as untrusted: only the whitelisted keys, with
// their types, ranges and string rules. nullopt without a valid width and height.
[[nodiscard]] std::optional<PhotoMeta> photoMetaFromReport(const nlohmann::json& report);

// The `image-meta-json` document: width and height always, every other field only when known.
void to_json(nlohmann::json& j, const PhotoMeta& meta);

}
