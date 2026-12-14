// vaulthalla-preview-raw: camera RAW stills (RW2, CR2/CR3, NEF, ARW, DNG, RAF, ORF and the rest LibRaw reads).
// Spawned by the daemon (preview::render, Still.hpp) through preview::derive::Runner, one process per still, confined
// by the daemon's rlimits plus the Landlock and seccomp sandbox runMain applies before any input is parsed. LibRaw is
// built with OpenMP on Debian/Ubuntu; this helper pins it to one thread, so its seccomp filter denies clone outright.
//
//   still --size N   the image whose longest edge should reach N pixels (16-8192):
//                    1. the embedded preview (unpack_thumb): a JPEG is written as is; an RGB bitmap as binary PPM;
//                    2. a half-size decode (no demosaic, camera white balance, sRGB, 8 bit) only when there is no
//                       usable embedded preview or it is smaller than N and the decode is larger; written as PPM,
//                       halved while it stays at least N, already upright.
//                    Result: {"format": "jpeg"|"ppm", "width", "height", "source": "embedded"|"decoded",
//                    "orientation": EXIF 1-8 the daemon still has to apply (1 for decoded output)}.
//   meta             photo details (derived kind image-meta-json), written to stdout as one JSON object and returned
//                    as the result: "width"/"height" of the full image as displayed (LibRaw's output size after the
//                    camera orientation) and, when known, "make", "model", "lens", "taken_at" (the original date-time
//                    as the camera wrote it, "YYYY:MM:DD HH:MM:SS"), "iso", "exposure_time" (seconds), "f_number" and
//                    "focal_length_mm". Nothing else: no GPS, serial numbers or names. The daemon re-checks the report
//                    (preview/contract/PhotoMeta.hpp) before storing it.
//
// Exit codes per common/protocol.hpp: unsupported (LibRaw does not know the format), invalid_input (corrupt or no
// image at all), limit_exceeded (LibRaw's memory or size caps, or the input above the cap).

#include "common/protocol.hpp"

#include <libraw/libraw.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

// LibRaw's OpenMP runtime, when the distribution built it with one (weak: absent without OpenMP).
extern "C" void omp_set_num_threads(int) __attribute__((weak));

namespace vh::helpers::raw {

namespace {

// The daemon refuses sources above http_preview_server.max_preview_size_mb first; this is the helper's own ceiling.
constexpr uint64_t kMaxInputBytes = 1ull << 30;
constexpr unsigned kMaxRawMemoryMb = 1024;

struct Still {
    std::vector<uint8_t> bytes;
    bool jpeg = false;
    uint32_t width = 0;
    uint32_t height = 0;
    int orientation = 1;
    std::string source;
};

// LibRaw's flip (0, 3 = 180°, 5 = 90° counter-clockwise, 6 = 90° clockwise) as the EXIF orientation that undoes it.
int exifOrientation(const int flip) {
    switch (flip) {
        case 3: return 3;
        case 5: return 8;
        case 6: return 6;
        default: return 1;
    }
}

// Width and height from a JPEG's first SOFn header; nullopt when the bytes don't parse as one.
std::optional<std::pair<uint32_t, uint32_t>> jpegSize(const std::span<const uint8_t> d) {
    if (d.size() < 4 || d[0] != 0xFF || d[1] != 0xD8) return std::nullopt;
    std::size_t o = 2;
    while (o + 4 <= d.size()) {
        if (d[o] != 0xFF) return std::nullopt;
        const uint8_t marker = d[o + 1];
        if (marker == 0xFF) {   // fill byte
            ++o;
            continue;
        }
        if (marker == 0xD8 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
            o += 2;
            continue;
        }
        if (marker == 0xD9 || marker == 0xDA) return std::nullopt;   // no frame header before the scan
        const std::size_t len = (static_cast<std::size_t>(d[o + 2]) << 8) | d[o + 3];
        if (len < 2) return std::nullopt;
        const bool sof = marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC;
        if (sof) {
            if (o + 9 > d.size()) return std::nullopt;
            const uint32_t h = (static_cast<uint32_t>(d[o + 5]) << 8) | d[o + 6];
            const uint32_t w = (static_cast<uint32_t>(d[o + 7]) << 8) | d[o + 8];
            if (w == 0 || h == 0) return std::nullopt;
            return std::make_pair(w, h);
        }
        o += 2 + len;
    }
    return std::nullopt;
}

// Halves (2x2 box average) while the result still reaches `size` on its longest edge.
void shrink(std::vector<uint8_t>& rgb, uint32_t& width, uint32_t& height, const uint32_t size) {
    while (std::max(width, height) / 2 >= size && width >= 2 && height >= 2) {
        const uint32_t w = width / 2, h = height / 2;
        std::vector<uint8_t> out(static_cast<std::size_t>(w) * h * 3);
        for (uint32_t y = 0; y < h; ++y) {
            const uint8_t* r0 = &rgb[(static_cast<std::size_t>(2 * y) * width) * 3];
            const uint8_t* r1 = r0 + static_cast<std::size_t>(width) * 3;
            uint8_t* o = &out[static_cast<std::size_t>(y) * w * 3];
            for (uint32_t x = 0; x < w; ++x)
                for (int c = 0; c < 3; ++c)
                    o[x * 3 + c] = static_cast<uint8_t>((r0[6 * x + c] + r0[6 * x + 3 + c] + r1[6 * x + c] +
                                                         r1[6 * x + 3 + c] + 2) / 4);
        }
        rgb = std::move(out);
        width = w;
        height = h;
    }
}

std::vector<uint8_t> ppm(const std::vector<uint8_t>& rgb, const uint32_t width, const uint32_t height) {
    std::array<char, 64> header{};
    const int n = std::snprintf(header.data(), header.size(), "P6\n%u %u\n255\n", width, height);
    std::vector<uint8_t> out(header.data(), header.data() + n);
    out.insert(out.end(), rgb.begin(), rgb.end());
    return out;
}

[[noreturn]] void fail(const int rc, const std::string& what) {
    const std::string message = what + ": " + libraw_strerror(rc);
    switch (rc) {
        case LIBRAW_FILE_UNSUPPORTED: throw Unsupported(message);
        case LIBRAW_UNSUFFICIENT_MEMORY:
        case LIBRAW_TOO_BIG:
        case LIBRAW_MEMPOOL_OVERFLOW: throw LimitExceeded(message);
        default: throw InvalidInput(message);
    }
}

struct ProcessedImage {
    libraw_processed_image_t* image = nullptr;
    ~ProcessedImage() {
        if (image) LibRaw::dcraw_clear_mem(image);
    }
};

// The embedded preview, if LibRaw finds one it can hand over as a JPEG or an 8-bit RGB bitmap.
std::optional<Still> embedded(LibRaw& raw, const int orientation) {
    if (raw.unpack_thumb() != LIBRAW_SUCCESS) return std::nullopt;
    const auto& t = raw.imgdata.thumbnail;
    if (!t.thumb || t.tlength == 0) return std::nullopt;
    const std::span<const uint8_t> bytes(reinterpret_cast<const uint8_t*>(t.thumb), t.tlength);

    Still still;
    still.source = "embedded";
    still.orientation = orientation;
    if (t.tformat == LIBRAW_THUMBNAIL_JPEG) {
        const auto size = jpegSize(bytes);
        if (!size) return std::nullopt;
        still.jpeg = true;
        still.width = size->first;
        still.height = size->second;
        still.bytes.assign(bytes.begin(), bytes.end());
        return still;
    }
    if (t.tformat == LIBRAW_THUMBNAIL_BITMAP && t.tcolors == 3 && t.twidth > 0 && t.theight > 0 &&
        static_cast<uint64_t>(t.twidth) * t.theight * 3 <= t.tlength) {
        still.width = t.twidth;
        still.height = t.theight;
        std::vector<uint8_t> rgb(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(still.width * still.height * 3));
        still.bytes = ppm(rgb, still.width, still.height);
        return still;
    }
    return std::nullopt;   // 16-bit, layered, H.265 previews: decode instead
}

// A half-size decode: one output pixel per Bayer quad, so no demosaic; upright (LibRaw applies the flip).
Still decoded(LibRaw& raw, const uint32_t size) {
    auto& params = raw.imgdata.params;
    params.half_size = 1;
    params.use_camera_wb = 1;
    params.output_bps = 8;
    if (const int rc = raw.unpack(); rc != LIBRAW_SUCCESS) fail(rc, "unpack");
    if (const int rc = raw.dcraw_process(); rc != LIBRAW_SUCCESS) fail(rc, "process");
    int rc = LIBRAW_SUCCESS;
    ProcessedImage processed{raw.dcraw_make_mem_image(&rc)};
    if (!processed.image) fail(rc == LIBRAW_SUCCESS ? LIBRAW_UNSPECIFIED_ERROR : rc, "image");
    const auto& img = *processed.image;
    if (img.type != LIBRAW_IMAGE_BITMAP || img.colors != 3 || img.bits != 8 || img.width == 0 || img.height == 0 ||
        static_cast<uint64_t>(img.width) * img.height * 3 > img.data_size)
        throw InvalidInput("unexpected decoded image layout");

    Still still;
    still.source = "decoded";
    still.width = img.width;
    still.height = img.height;
    std::vector<uint8_t> rgb(img.data, img.data + static_cast<std::size_t>(still.width) * still.height * 3);
    shrink(rgb, still.width, still.height, size);
    still.bytes = ppm(rgb, still.width, still.height);
    return still;
}

// A LibRaw text field: at most 64 bytes, up to the first NUL, printable ASCII only, trimmed; nullopt when empty.
std::optional<std::string> text(const char* field, const std::size_t capacity) {
    const std::size_t n = ::strnlen(field, std::min<std::size_t>(capacity, 64));
    std::string out;
    for (std::size_t i = 0; i < n; ++i)
        if (field[i] >= 0x20 && field[i] <= 0x7E) out.push_back(field[i]);
    const auto first = out.find_first_not_of(' ');
    if (first == std::string::npos) return std::nullopt;
    return out.substr(first, out.find_last_not_of(' ') - first + 1);
}

nlohmann::json metaCommand(const Args&, RangeClient& input, OutputSink& output) {
    if (input.size() == 0) throw InvalidInput("empty input");
    const auto data = input.readAll(kMaxInputBytes);

    if (omp_set_num_threads) omp_set_num_threads(1);
    const auto raw = std::make_unique<LibRaw>();
    raw->imgdata.rawparams.max_raw_memory_mb = kMaxRawMemoryMb;
    if (const int rc = raw->open_buffer(data.data(), data.size()); rc != LIBRAW_SUCCESS) fail(rc, "open");
    // The output size: Fuji's 45° layouts and non-square pixels resolved, width and height swapped for a quarter turn.
    if (const int rc = raw->adjust_sizes_info_only(); rc != LIBRAW_SUCCESS) fail(rc, "sizes");
    const auto& sizes = raw->imgdata.sizes;
    if (sizes.iwidth == 0 || sizes.iheight == 0) throw InvalidInput("no image size");

    nlohmann::json doc{{"width", sizes.iwidth}, {"height", sizes.iheight}};
    const auto put = [&doc](const char* key, std::optional<std::string> value) {
        if (value) doc[key] = std::move(*value);
    };
    const auto& id = raw->imgdata.idata;
    const auto& lens = raw->imgdata.lens;
    const auto& other = raw->imgdata.other;
    put("make", text(id.make, sizeof id.make));
    put("model", text(id.model, sizeof id.model));
    auto lensName = text(lens.Lens, sizeof lens.Lens);
    if (!lensName) lensName = text(lens.makernotes.Lens, sizeof lens.makernotes.Lens);
    put("lens", std::move(lensName));
    if (other.iso_speed >= 1) doc["iso"] = static_cast<uint32_t>(std::lround(other.iso_speed));
    if (other.shutter > 0) doc["exposure_time"] = other.shutter;
    if (other.aperture > 0) doc["f_number"] = other.aperture;
    if (other.focal_len > 0) doc["focal_length_mm"] = other.focal_len;
    // LibRaw turns the camera's date-time into a time_t with mktime(); main() pinned the zone to UTC, so gmtime
    // gives back the fields exactly as written, with no zone guessed.
    if (other.timestamp > 0) {
        std::tm tm{};
        std::array<char, 32> when{};
        if (::gmtime_r(&other.timestamp, &tm) && std::strftime(when.data(), when.size(), "%Y:%m:%d %H:%M:%S", &tm) == 19)
            doc["taken_at"] = std::string(when.data(), 19);
    }

    const std::string body = doc.dump();
    output.write(std::span(reinterpret_cast<const uint8_t*>(body.data()), body.size()));
    return doc;
}

nlohmann::json stillCommand(const Args& args, RangeClient& input, OutputSink& output) {
    const auto size = static_cast<uint32_t>(std::clamp<uint64_t>(args.u64("size", 1024), 16, 8192));
    if (input.size() == 0) throw InvalidInput("empty input");
    const auto data = input.readAll(kMaxInputBytes);

    if (omp_set_num_threads) omp_set_num_threads(1);
    // LibRaw's object is large (several hundred KiB): never on the stack.
    const auto raw = std::make_unique<LibRaw>();
    raw->imgdata.rawparams.max_raw_memory_mb = kMaxRawMemoryMb;
    if (const int rc = raw->open_buffer(data.data(), data.size()); rc != LIBRAW_SUCCESS) fail(rc, "open");
    const int orientation = exifOrientation(raw->imgdata.sizes.flip);

    auto best = embedded(*raw, orientation);
    if (!best || std::max(best->width, best->height) < size) {
        try {
            auto full = decoded(*raw, size);
            if (!best || std::max(full.width, full.height) > std::max(best->width, best->height)) best = std::move(full);
        } catch (const LimitExceeded&) {
            if (!best) throw;
        } catch (const InvalidInput&) {
            if (!best) throw;   // a damaged RAW with an intact preview still shows the preview
        } catch (const Unsupported&) {
            if (!best) throw;
        }
    }

    output.write(best->bytes);
    return {{"format", best->jpeg ? "jpeg" : "ppm"},
            {"width", best->width},
            {"height", best->height},
            {"source", best->source},
            {"orientation", best->source == "decoded" ? 1 : best->orientation}};
}

}

}

int main(int argc, char** argv) {
    namespace h = vh::helpers;
    // LibRaw converts EXIF date-times with mktime(): pinned to UTC (before the sandbox, so no zone file is looked
    // for afterwards), meta's gmtime_r() round trip returns them as the camera wrote them.
    ::setenv("TZ", "UTC0", 1);
    ::tzset();
    return h::runMain(argc, argv, [](const h::Args& args, h::RangeClient& input, h::OutputSink& output) {
        if (args.command == "still") return h::raw::stillCommand(args, input, output);
        if (args.command == "meta") return h::raw::metaCommand(args, input, output);
        throw h::Unsupported("unknown command '" + args.command + "'");
    }, [](const h::Args&) {
        h::sandbox::Options options;
        options.allowThreads = false;
        return options;
    });
}
