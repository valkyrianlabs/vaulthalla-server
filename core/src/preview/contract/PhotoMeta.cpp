#include "preview/contract/PhotoMeta.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <string_view>
#include <vector>

namespace vh::preview::contract {

// Named (not anonymous): PhotoMeta.cpp shares unity chunks with the rest of preview.
namespace photo_meta_impl {

constexpr uint32_t kTagMake = 0x010F, kTagModel = 0x0110, kTagOrientation = 0x0112, kTagExifIfd = 0x8769;
constexpr uint32_t kTagExposureTime = 0x829A, kTagFNumber = 0x829D, kTagIsoRatings = 0x8827, kTagIsoSpeed = 0x8833,
                   kTagDateTimeOriginal = 0x9003, kTagFocalLength = 0x920A, kTagLensModel = 0xA434;
constexpr uint32_t kTypeAscii = 2, kTypeShort = 3, kTypeLong = 4, kTypeRational = 5, kTypeIfd = 13;

// Plausibility bounds: anything outside is a damaged or hostile value, not a photo fact.
constexpr uint32_t kMaxDimension = 1'000'000;
constexpr double kMaxExposureSeconds = 100'000;
constexpr double kMaxFNumber = 1'000;
constexpr double kMaxFocalLengthMm = 100'000;
constexpr uint32_t kMaxIso = 100'000'000;

// Marker segments walked before giving up (fill bytes count): far more than any camera writes before the scan.
constexpr int kMaxJpegSteps = 4096;
constexpr std::size_t kMaxSegmentPayload = 65533;   // a segment length is 16 bits and counts itself
constexpr std::size_t kStillHeaderBytes = 64 * 1024;

struct Tiff {
    std::span<const uint8_t> b;
    bool le = false;

    [[nodiscard]] uint64_t size() const { return b.size(); }
    // Callers check at + 2 / at + 4 <= size() first.
    [[nodiscard]] uint32_t u16(const uint64_t at) const {
        return le ? b[at] | (static_cast<uint32_t>(b[at + 1]) << 8) : (static_cast<uint32_t>(b[at]) << 8) | b[at + 1];
    }
    [[nodiscard]] uint32_t u32(const uint64_t at) const {
        return le ? u16(at) | (u16(at + 2) << 16) : (u16(at) << 16) | u16(at + 2);
    }
};

[[nodiscard]] uint64_t typeSize(const uint32_t type) {
    switch (type) {
        case 1: case 2: case 6: case 7: return 1;   // BYTE, ASCII, SBYTE, UNDEFINED
        case 3: case 8: return 2;                   // SHORT, SSHORT
        case 4: case 9: case 11: case 13: return 4; // LONG, SLONG, FLOAT, IFD
        case 5: case 10: case 12: return 8;         // RATIONAL, SRATIONAL, DOUBLE
        default: return 0;
    }
}

struct Entry {
    uint32_t tag{}, type{}, count{};
    uint64_t at{};          // the entry itself
    uint64_t valueAt{};     // inline (entry + 8) or the offset it names
    bool valueInside{};     // the whole value lies inside the TIFF structure
};

// Calls f for every entry of the IFD at `ifd`; nothing when the IFD's offset or its whole entry table does not fit.
template<class F>
void forEachEntry(const Tiff& t, const uint64_t ifd, F&& f) {
    if (ifd < 8 || ifd + 2 > t.size()) return;
    const uint64_t count = t.u16(ifd);
    if (ifd + 2 + count * 12 > t.size()) return;
    for (uint64_t i = 0; i < count; ++i) {
        Entry e;
        e.at = ifd + 2 + i * 12;
        e.tag = t.u16(e.at);
        e.type = t.u16(e.at + 2);
        e.count = t.u32(e.at + 4);
        const uint64_t unit = typeSize(e.type);
        const uint64_t bytes = unit * e.count;   // < 2^35: no overflow
        e.valueAt = bytes <= 4 ? e.at + 8 : t.u32(e.at + 8);
        e.valueInside = unit != 0 && e.count != 0 && e.valueAt + bytes <= t.size();
        f(e);
    }
}

[[nodiscard]] std::optional<std::string> clean(std::string_view raw) {
    raw = raw.substr(0, std::min(raw.size(), kPhotoMetaMaxString));
    if (const auto nul = raw.find('\0'); nul != std::string_view::npos) raw = raw.substr(0, nul);
    std::string out;
    out.reserve(raw.size());
    for (const char c : raw)
        if (c >= 0x20 && c <= 0x7E) out.push_back(c);
    const auto first = out.find_first_not_of(' ');
    if (first == std::string::npos) return std::nullopt;
    const auto last = out.find_last_not_of(' ');
    return out.substr(first, last - first + 1);
}

// "YYYY:MM:DD HH:MM:SS" with plausible numbers; the blank "    :  :     :  :  " cameras write when unset is not.
[[nodiscard]] bool exifDateTime(const std::string_view s) {
    if (s.size() != 19) return false;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (i == 4 || i == 7 || i == 13 || i == 16) {
            if (c != ':') return false;
        } else if (i == 10) {
            if (c != ' ') return false;
        } else if (c < '0' || c > '9') {
            return false;
        }
    }
    const auto num = [&s](const std::size_t at, const std::size_t len) {
        int v = 0;
        for (std::size_t i = at; i < at + len; ++i) v = v * 10 + (s[i] - '0');
        return v;
    };
    return num(0, 4) > 0 && num(5, 2) >= 1 && num(5, 2) <= 12 && num(8, 2) >= 1 && num(8, 2) <= 31 &&
           num(11, 2) <= 23 && num(14, 2) <= 59 && num(17, 2) <= 60;
}

[[nodiscard]] std::optional<double> positive(const double v, const double max) {
    if (!std::isfinite(v) || v <= 0 || v > max) return std::nullopt;
    return v;
}

[[nodiscard]] std::optional<std::string> ascii(const Tiff& t, const Entry& e) {
    if (e.type != kTypeAscii || !e.valueInside) return std::nullopt;
    const auto n = std::min<uint64_t>(e.count, kPhotoMetaMaxString);
    return clean({reinterpret_cast<const char*>(t.b.data() + e.valueAt), static_cast<std::size_t>(n)});
}

[[nodiscard]] std::optional<uint32_t> integer(const Tiff& t, const Entry& e) {
    if (!e.valueInside) return std::nullopt;
    if (e.type == kTypeShort) return t.u16(e.valueAt);
    if (e.type == kTypeLong) return t.u32(e.valueAt);
    return std::nullopt;
}

[[nodiscard]] std::optional<double> rational(const Tiff& t, const Entry& e, const double max) {
    if (e.type != kTypeRational || !e.valueInside) return std::nullopt;
    const uint32_t num = t.u32(e.valueAt), den = t.u32(e.valueAt + 4);
    if (den == 0) return std::nullopt;
    return positive(static_cast<double>(num) / den, max);
}

template<class T>
void keepFirst(std::optional<T>& slot, std::optional<T>&& value) {
    if (!slot && value) slot = std::move(value);
}

// Reads `len` bytes at `offset` as a view; for a span the view is the input itself, for a reader it lives in one
// reusable buffer of fixed size (len never exceeds kMaxSegmentPayload), valid until the next call.
struct SpanSource {
    std::span<const uint8_t> b;
    [[nodiscard]] uint64_t size() const { return b.size(); }
    [[nodiscard]] std::span<const uint8_t> view(const uint64_t offset, const std::size_t len) const {
        if (offset >= b.size()) return {};
        return b.subspan(static_cast<std::size_t>(offset), static_cast<std::size_t>(std::min<uint64_t>(len, b.size() - offset)));
    }
};

struct ReaderSource {
    const ByteReader& read;
    uint64_t total;
    std::vector<uint8_t> buffer;
    [[nodiscard]] uint64_t size() const { return total; }
    [[nodiscard]] std::span<const uint8_t> view(const uint64_t offset, const std::size_t len) {
        if (offset >= total) return {};
        if (buffer.empty()) buffer.resize(kMaxSegmentPayload);
        const auto want = std::min<uint64_t>({len, buffer.size(), total - offset});
        std::size_t got = 0;
        while (got < want) {
            const auto n = read(offset + got, std::span<uint8_t>(buffer.data() + got, static_cast<std::size_t>(want - got)));
            if (n == 0) break;
            got += n;
        }
        return {buffer.data(), got};
    }
};

template<class Source>
JpegScan scan(Source& src) {
    JpegScan out;
    const auto soi = src.view(0, 2);
    if (soi.size() < 2 || soi[0] != 0xFF || soi[1] != 0xD8) return out;
    out.jpeg = true;

    bool exifSeen = false;
    uint64_t pos = 2;
    for (int step = 0; step < kMaxJpegSteps && pos + 4 <= src.size(); ++step) {
        const auto h = src.view(pos, 4);
        if (h.size() < 4 || h[0] != 0xFF) break;
        const uint8_t marker = h[1];
        if (marker == 0xFF) {   // fill byte
            ++pos;
            continue;
        }
        if (marker == 0x01 || marker == 0xD8 || (marker >= 0xD0 && marker <= 0xD7)) {
            pos += 2;
            continue;
        }
        if (marker == 0xDA || marker == 0xD9) break;   // the scan (or the end): Exif and frame header come before
        const std::size_t len = (static_cast<std::size_t>(h[2]) << 8) | h[3];
        if (len < 2 || len > src.size() - pos - 2) break;

        if (marker == 0xE1 && !exifSeen) {
            const auto segment = src.view(pos + 4, len - 2);
            static constexpr std::array<uint8_t, 6> kExif{'E', 'x', 'i', 'f', 0, 0};
            if (segment.size() == len - 2 && segment.size() >= kExif.size() &&
                std::equal(kExif.begin(), kExif.end(), segment.begin())) {
                out.exif = parseExifTiff(segment.subspan(kExif.size()));
                exifSeen = true;
            }
        }
        const bool sof = marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC;
        if (sof && !out.width && len >= 7) {
            const auto frame = src.view(pos + 4, 5);   // precision, height, width
            if (frame.size() == 5) {
                const uint32_t height = (static_cast<uint32_t>(frame[1]) << 8) | frame[2];
                const uint32_t width = (static_cast<uint32_t>(frame[3]) << 8) | frame[4];
                if (width > 0 && height > 0) {   // a zero height defers to a DNL marker: no size known here
                    out.width = width;
                    out.height = height;
                }
            }
        }
        pos += 2 + len;
    }
    return out;
}

template<class Source>
PhotoMetaRead read(Source& src, const StillDimensions& dimensions) {
    PhotoMetaRead out;
    const auto head = src.view(0, 3);
    if (head.size() == 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF) {
        const auto s = scan(src);
        if (!s.width || !s.height) {
            out.failure = PhotoMetaFailure::JpegWithoutFrameHeader;
            return out;
        }
        out.meta = s.exif;
        const bool turned = out.meta.orientation >= 5;   // 5-8 turn the image a quarter
        out.meta.width = turned ? *s.height : *s.width;
        out.meta.height = turned ? *s.width : *s.height;
        return out;
    }
    // PNG, GIF, BMP, PNM...: their sizes sit in the first bytes.
    const auto prefix = src.view(0, kStillHeaderBytes);
    const auto dims = dimensions ? dimensions(prefix) : std::nullopt;
    if (!dims) {
        out.failure = PhotoMetaFailure::UnsupportedImage;
        return out;
    }
    out.meta.width = dims->first;
    out.meta.height = dims->second;
    return out;
}

}

PhotoMeta parseExifTiff(const std::span<const uint8_t> tiff) {
    namespace impl = photo_meta_impl;
    PhotoMeta out;
    if (tiff.size() < 8) return out;
    impl::Tiff t{tiff};
    if (tiff[0] == 'I' && tiff[1] == 'I') t.le = true;
    else if (tiff[0] != 'M' || tiff[1] != 'M') return out;
    if (t.u16(2) != 42) return out;

    const uint64_t ifd0 = t.u32(4);
    std::optional<uint64_t> exifIfd;
    bool orientationSeen = false;
    impl::forEachEntry(t, ifd0, [&](const impl::Entry& e) {
        switch (e.tag) {
            case impl::kTagMake: impl::keepFirst(out.make, impl::ascii(t, e)); break;
            case impl::kTagModel: impl::keepFirst(out.model, impl::ascii(t, e)); break;
            case impl::kTagOrientation:
                // The first one decides: one SHORT 1-8, anything else means upright.
                if (orientationSeen) break;
                orientationSeen = true;
                if (e.type == impl::kTypeShort && e.count == 1) {
                    const auto v = t.u16(e.valueAt);
                    if (v >= 1 && v <= 8) out.orientation = static_cast<int>(v);
                }
                break;
            case impl::kTagExifIfd:
                if (!exifIfd && (e.type == impl::kTypeLong || e.type == impl::kTypeIfd) && e.count == 1)
                    exifIfd = t.u32(e.at + 8);
                break;
            default: break;   // GPS, serial numbers, names and everything else are never read
        }
    });
    if (!exifIfd) return out;

    std::optional<uint32_t> isoRatings, isoSpeed;
    impl::forEachEntry(t, *exifIfd, [&](const impl::Entry& e) {
        switch (e.tag) {
            case impl::kTagExposureTime:
                impl::keepFirst(out.exposureTime, impl::rational(t, e, impl::kMaxExposureSeconds));
                break;
            case impl::kTagFNumber: impl::keepFirst(out.fNumber, impl::rational(t, e, impl::kMaxFNumber)); break;
            case impl::kTagFocalLength:
                impl::keepFirst(out.focalLengthMm, impl::rational(t, e, impl::kMaxFocalLengthMm));
                break;
            case impl::kTagIsoRatings: impl::keepFirst(isoRatings, impl::integer(t, e)); break;
            case impl::kTagIsoSpeed:
                if (e.type == impl::kTypeLong) impl::keepFirst(isoSpeed, impl::integer(t, e));
                break;
            case impl::kTagLensModel: impl::keepFirst(out.lens, impl::ascii(t, e)); break;
            case impl::kTagDateTimeOriginal:
                if (!out.takenAt)
                    if (auto v = impl::ascii(t, e); v && impl::exifDateTime(*v)) out.takenAt = std::move(v);
                break;
            default: break;
        }
    });
    // ISOSpeedRatings is a SHORT and saturates at 65535; ISOSpeed carries the real value above that.
    std::optional<uint32_t> iso = isoRatings && *isoRatings != 65535 ? isoRatings : isoSpeed ? isoSpeed : isoRatings;
    if (iso && *iso > 0 && *iso <= impl::kMaxIso) out.iso = iso;
    return out;
}

JpegScan scanJpeg(const ByteReader& read, const uint64_t size) {
    photo_meta_impl::ReaderSource src{read, size, {}};
    return photo_meta_impl::scan(src);
}

JpegScan scanJpeg(const std::span<const uint8_t> bytes) {
    photo_meta_impl::SpanSource src{bytes};
    return photo_meta_impl::scan(src);
}

std::string_view describe(const PhotoMetaFailure failure) {
    switch (failure) {
        case PhotoMetaFailure::None: return "";
        case PhotoMetaFailure::JpegWithoutFrameHeader: return "JPEG without a frame header";
        case PhotoMetaFailure::UnsupportedImage: return "Unsupported or invalid image";
    }
    return "Unsupported or invalid image";
}

PhotoMetaRead readStillPhotoMeta(const ByteReader& read, const uint64_t size, const StillDimensions& dimensions) {
    photo_meta_impl::ReaderSource src{read, size, {}};
    return photo_meta_impl::read(src, dimensions);
}

PhotoMetaRead readStillPhotoMeta(const std::span<const uint8_t> bytes, const StillDimensions& dimensions) {
    photo_meta_impl::SpanSource src{bytes};
    return photo_meta_impl::read(src, dimensions);
}

std::optional<PhotoMeta> photoMetaFromReport(const nlohmann::json& report) {
    namespace impl = photo_meta_impl;
    if (!report.is_object()) return std::nullopt;
    const auto dimension = [&report](const char* key) -> std::optional<uint32_t> {
        const auto it = report.find(key);
        if (it == report.end() || !it->is_number_integer()) return std::nullopt;
        const auto v = it->get<int64_t>();
        if (v <= 0 || v > impl::kMaxDimension) return std::nullopt;
        return static_cast<uint32_t>(v);
    };
    const auto width = dimension("width"), height = dimension("height");
    if (!width || !height) return std::nullopt;

    PhotoMeta meta;
    meta.width = *width;
    meta.height = *height;
    const auto text = [&report](const char* key) -> std::optional<std::string> {
        const auto it = report.find(key);
        if (it == report.end() || !it->is_string()) return std::nullopt;
        return impl::clean(it->get_ref<const std::string&>());
    };
    const auto number = [&report](const char* key, const double max) -> std::optional<double> {
        const auto it = report.find(key);
        if (it == report.end() || !it->is_number()) return std::nullopt;
        return impl::positive(it->get<double>(), max);
    };
    meta.make = text("make");
    meta.model = text("model");
    meta.lens = text("lens");
    if (auto taken = text("taken_at"); taken && impl::exifDateTime(*taken)) meta.takenAt = std::move(taken);
    if (const auto iso = number("iso", impl::kMaxIso); iso && *iso >= 1)
        meta.iso = static_cast<uint32_t>(std::lround(*iso));
    meta.exposureTime = number("exposure_time", impl::kMaxExposureSeconds);
    meta.fNumber = number("f_number", impl::kMaxFNumber);
    meta.focalLengthMm = number("focal_length_mm", impl::kMaxFocalLengthMm);
    return meta;
}

void to_json(nlohmann::json& j, const PhotoMeta& meta) {
    j = nlohmann::json{{"width", meta.width}, {"height", meta.height}};
    if (meta.make) j["make"] = *meta.make;
    if (meta.model) j["model"] = *meta.model;
    if (meta.lens) j["lens"] = *meta.lens;
    if (meta.takenAt) j["taken_at"] = *meta.takenAt;
    if (meta.iso) j["iso"] = *meta.iso;
    if (meta.exposureTime) j["exposure_time"] = *meta.exposureTime;
    if (meta.fNumber) j["f_number"] = *meta.fNumber;
    if (meta.focalLengthMm) j["focal_length_mm"] = *meta.focalLengthMm;
}

}
