// Photo details (derived kind image-meta-json): the daemon's own bounded Exif and image-header reader
// (preview/contract/PhotoMeta.hpp, render::readPhotoMeta), the re-check of the RAW helper's report, the document's shape and the plan entries
// that announce it. DB-free; the queue and HTTP paths are covered in test_derive_queue.cpp and test_http_access.cpp,
// the RAW helper's own `meta` command in test_preview_media_helper.cpp. Every fixture is generated here.
#include "preview/contract/PhotoMeta.hpp"
#include "preview/contract/Plan.hpp"
#include "preview/derive/Queue.hpp"
#include "preview/derive/Runner.hpp"
#include "preview/render/Raster.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <turbojpeg.h>

#include <algorithm>
#include <initializer_list>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace vh::preview::render::test_photo_meta {

namespace {

using contract::ByteReader;
using contract::Capability;
using contract::classify;
using contract::derivedKindCapability;
using contract::kPhotoMetaMaxString;
using contract::parseExifTiff;
using contract::PhotoMeta;
using contract::photoMetaFromReport;
using contract::scanJpeg;

using Bytes = std::vector<uint8_t>;

// A flat grey baseline JPEG.
Bytes jpegOf(const int w, const int h) {
    std::vector<uint8_t> rgb(static_cast<std::size_t>(w) * h * 3, 120);
    tjhandle tj = tjInitCompress();
    unsigned char* buf = nullptr;
    unsigned long size = 0;
    tjCompress2(tj, rgb.data(), w, 0, h, TJPF_RGB, &buf, &size, TJSAMP_444, 90, 0);
    Bytes out(buf, buf + size);
    tjFree(buf);
    tjDestroy(tj);
    return out;
}

// `jpeg` with a segment (marker, payload) inserted after SOI; `lengthDelta` misstates its length.
Bytes withSegment(const Bytes& jpeg, const uint8_t marker, const Bytes& payload, const int lengthDelta = 0) {
    Bytes out(jpeg.begin(), jpeg.begin() + 2);
    const auto len = static_cast<uint32_t>(static_cast<int>(payload.size()) + 2 + lengthDelta);
    out.insert(out.end(), {0xFF, marker, static_cast<uint8_t>(len >> 8), static_cast<uint8_t>(len)});
    out.insert(out.end(), payload.begin(), payload.end());
    out.insert(out.end(), jpeg.begin() + 2, jpeg.end());
    return out;
}

Bytes exifPayload(const Bytes& tiff) {
    Bytes p{'E', 'x', 'i', 'f', 0, 0};
    p.insert(p.end(), tiff.begin(), tiff.end());
    return p;
}

Bytes withExif(const Bytes& jpeg, const Bytes& tiff, const int lengthDelta = 0) {
    return withSegment(jpeg, 0xE1, exifPayload(tiff), lengthDelta);
}

// One IFD entry; `value` already in the file's byte order.
struct Field {
    uint16_t tag, type;
    uint32_t count;
    Bytes value;
    std::optional<uint32_t> offset;   // forces the value offset (malformed cases); the value then isn't stored
};
using Ifd = std::vector<Field>;

// Builds the TIFF structure of an Exif segment in either byte order: IFD0 at 8, then the Exif sub-IFD and the GPS IFD
// (their pointer entries are appended to IFD0 when they have entries), each followed by its out-of-line values.
struct TiffBuilder {
    bool le = true;

    void put16(Bytes& v, const uint32_t x) const {
        if (le) v.insert(v.end(), {static_cast<uint8_t>(x), static_cast<uint8_t>(x >> 8)});
        else v.insert(v.end(), {static_cast<uint8_t>(x >> 8), static_cast<uint8_t>(x)});
    }
    void put32(Bytes& v, const uint32_t x) const {
        put16(v, le ? x & 0xFFFF : x >> 16);
        put16(v, le ? x >> 16 : x & 0xFFFF);
    }
    [[nodiscard]] Bytes u16(const uint32_t x) const { Bytes v; put16(v, x); return v; }
    [[nodiscard]] Bytes u32(const uint32_t x) const { Bytes v; put32(v, x); return v; }

    [[nodiscard]] Field ascii(const uint16_t tag, const std::string& s) const {
        Bytes v(s.begin(), s.end());
        v.push_back(0);
        return {tag, 2, static_cast<uint32_t>(v.size()), v, std::nullopt};
    }
    [[nodiscard]] Field shortTag(const uint16_t tag, const uint32_t x) const { return {tag, 3, 1, u16(x), std::nullopt}; }
    [[nodiscard]] Field longTag(const uint16_t tag, const uint32_t x) const { return {tag, 4, 1, u32(x), std::nullopt}; }
    [[nodiscard]] Field rational(const uint16_t tag, const uint32_t num, const uint32_t den) const {
        auto v = u32(num);
        const auto d = u32(den);
        v.insert(v.end(), d.begin(), d.end());
        return {tag, 5, 1, v, std::nullopt};
    }

    [[nodiscard]] static uint32_t blockSize(const Ifd& ifd) {
        uint32_t size = 2 + static_cast<uint32_t>(ifd.size()) * 12 + 4;
        for (const auto& f : ifd)
            if (!f.offset && f.value.size() > 4) size += static_cast<uint32_t>((f.value.size() + 1) & ~std::size_t{1});
        return size;
    }

    void block(Bytes& out, const Ifd& ifd) const {
        const auto base = static_cast<uint32_t>(out.size());
        uint32_t data = base + 2 + static_cast<uint32_t>(ifd.size()) * 12 + 4;
        Bytes values;
        put16(out, static_cast<uint32_t>(ifd.size()));
        for (const auto& f : ifd) {
            put16(out, f.tag);
            put16(out, f.type);
            put32(out, f.count);
            if (f.offset) {
                put32(out, *f.offset);
            } else if (f.value.size() <= 4) {
                auto v = f.value;
                v.resize(4, 0);
                out.insert(out.end(), v.begin(), v.end());
            } else {
                put32(out, data + static_cast<uint32_t>(values.size()));
                values.insert(values.end(), f.value.begin(), f.value.end());
                if (values.size() % 2) values.push_back(0);
            }
        }
        put32(out, 0);   // no next IFD
        out.insert(out.end(), values.begin(), values.end());
    }

    [[nodiscard]] Bytes build(Ifd ifd0, const Ifd& exif = {}, const Ifd& gps = {}) const {
        // Pointer entries first, with placeholder offsets; IFD0's size doesn't depend on their values.
        if (!exif.empty()) ifd0.push_back(longTag(0x8769, 0));
        if (!gps.empty()) ifd0.push_back(longTag(0x8825, 0));
        const uint32_t exifAt = 8 + blockSize(ifd0);
        const uint32_t gpsAt = exifAt + (exif.empty() ? 0 : blockSize(exif));
        for (auto& f : ifd0) {
            if (f.tag == 0x8769) f.value = u32(exifAt);
            if (f.tag == 0x8825) f.value = u32(gpsAt);
        }
        Bytes t;
        t.insert(t.end(), le ? std::initializer_list<uint8_t>{'I', 'I'} : std::initializer_list<uint8_t>{'M', 'M'});
        put16(t, 42);
        put32(t, 8);
        block(t, ifd0);
        if (!exif.empty()) block(t, exif);
        if (!gps.empty()) block(t, gps);
        return t;
    }

    // A camera's usual set.
    [[nodiscard]] Ifd cameraIfd0(const uint32_t orientation = 1) const {
        return {ascii(0x010F, "Canon"), ascii(0x0110, "Canon EOS R5"), shortTag(0x0112, orientation)};
    }
    [[nodiscard]] Ifd cameraExif() const {
        return {rational(0x829A, 1, 250), rational(0x829D, 28, 10), shortTag(0x8827, 400),
                ascii(0x9003, "2024:05:06 07:08:09"), rational(0x920A, 50, 1), ascii(0xA434, "RF24-105mm F4 L IS USM")};
    }
};

nlohmann::json doc(const PhotoMeta& m) { return nlohmann::json(m); }

std::set<std::string> keysOf(const nlohmann::json& j) {
    std::set<std::string> out;
    for (const auto& [k, v] : j.items()) out.insert(k);
    return out;
}

const std::set<std::string> kAllowedKeys{"width", "height", "make", "model", "lens", "taken_at",
                                         "iso", "exposure_time", "f_number", "focal_length_mm"};

// Minimal headers of the formats stb sizes for the daemon.
Bytes pngHeader(const uint32_t w, const uint32_t h) {
    Bytes b{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R'};
    for (const uint32_t v : {w, h})
        for (int s = 24; s >= 0; s -= 8) b.push_back(static_cast<uint8_t>(v >> s));
    b.insert(b.end(), {8, 2, 0, 0, 0, 0, 0, 0, 0});   // 8-bit RGB, then a (zero) CRC
    return b;
}

Bytes gifHeader(const uint16_t w, const uint16_t h) {
    Bytes b{'G', 'I', 'F', '8', '9', 'a', static_cast<uint8_t>(w), static_cast<uint8_t>(w >> 8),
            static_cast<uint8_t>(h), static_cast<uint8_t>(h >> 8), 0, 0, 0};
    return b;
}

Bytes bmpHeader(const int32_t w, const int32_t h) {
    Bytes b{'B', 'M'};
    const auto le32 = [&b](const uint32_t v) {
        for (int s = 0; s < 32; s += 8) b.push_back(static_cast<uint8_t>(v >> s));
    };
    le32(54 + 4);   // file size
    le32(0);
    le32(54);       // pixel data offset
    le32(40);       // BITMAPINFOHEADER
    le32(static_cast<uint32_t>(w));
    le32(static_cast<uint32_t>(h));
    b.insert(b.end(), {1, 0, 24, 0});   // planes, bits per pixel
    for (int i = 0; i < 6; ++i) le32(0);
    le32(0);   // one (padded) pixel
    return b;
}

Bytes text(const std::string& s) { return {s.begin(), s.end()}; }

}

// ── Exif fields ──────────────────────────────────────────────────────────────────────────────────────────────

TEST(PhotoMetaExif, ReadsEveryFieldInBothByteOrders) {
    for (const bool le : {true, false}) {
        SCOPED_TRACE(le ? "II" : "MM");
        const TiffBuilder t{le};
        const auto meta = readPhotoMeta(withExif(jpegOf(24, 16), t.build(t.cameraIfd0(), t.cameraExif())));
        const nlohmann::json expected{{"width", 24},
                                      {"height", 16},
                                      {"make", "Canon"},
                                      {"model", "Canon EOS R5"},
                                      {"lens", "RF24-105mm F4 L IS USM"},
                                      {"taken_at", "2024:05:06 07:08:09"},
                                      {"iso", 400},
                                      {"exposure_time", 0.004},
                                      {"f_number", 2.8},
                                      {"focal_length_mm", 50.0}};
        EXPECT_EQ(doc(meta), expected) << doc(meta).dump();
    }
}

TEST(PhotoMetaExif, DimensionsAreAsDisplayedAfterTheOrientation) {
    for (uint32_t orientation = 1; orientation <= 8; ++orientation)
        for (const bool le : {true, false}) {
            SCOPED_TRACE(std::to_string(orientation) + (le ? " II" : " MM"));
            const TiffBuilder t{le};
            const auto file = withExif(jpegOf(24, 16), t.build(t.cameraIfd0(orientation)));
            const auto meta = readPhotoMeta(file);
            const bool turned = orientation >= 5;
            EXPECT_EQ(meta.width, turned ? 16u : 24u);
            EXPECT_EQ(meta.height, turned ? 24u : 16u);
            EXPECT_EQ(meta.orientation, static_cast<int>(orientation));
            EXPECT_EQ(jpegExifOrientation(file), static_cast<int>(orientation));   // the render path agrees
            EXPECT_FALSE(doc(meta).contains("orientation"));
        }
}

TEST(PhotoMetaExif, AFileWithoutExifHasItsSizeOnly) {
    const auto meta = readPhotoMeta(jpegOf(40, 30));
    EXPECT_EQ(doc(meta), (nlohmann::json{{"width", 40}, {"height", 30}}));
    // An XMP APP1 is not Exif; an Exif segment after it still is.
    const auto xmp = std::string("http://ns.adobe.com/xap/1.0/") + '\0' + "<x:xmpmeta/>";
    const auto onlyXmp = withSegment(jpegOf(40, 30), 0xE1, text(xmp));
    EXPECT_EQ(doc(readPhotoMeta(onlyXmp)), (nlohmann::json{{"width", 40}, {"height", 30}}));
    const TiffBuilder t;
    const auto both = withSegment(withExif(jpegOf(40, 30), t.build(t.cameraIfd0())), 0xE1, text(xmp));
    EXPECT_EQ(readPhotoMeta(both).make, "Canon");
}

TEST(PhotoMetaStill, OtherStillsCarryTheirSizeOnly) {
    EXPECT_EQ(doc(readPhotoMeta(pngHeader(640, 480))), (nlohmann::json{{"width", 640}, {"height", 480}}));
    EXPECT_EQ(readPhotoMeta(pngHeader(40000, 10)).width, 40000u);   // its size, even where the render path stops
    EXPECT_EQ(doc(readPhotoMeta(gifHeader(320, 200))), (nlohmann::json{{"width", 320}, {"height", 200}}));
    EXPECT_EQ(doc(readPhotoMeta(bmpHeader(7, -5))), (nlohmann::json{{"width", 7}, {"height", 5}}));   // top-down
    EXPECT_EQ(doc(readPhotoMeta(text("P6\n# a comment\n12 9\n255\n"))), (nlohmann::json{{"width", 12}, {"height", 9}}));
}

TEST(PhotoMetaStill, WithoutASizeThereIsNoDocument) {
    EXPECT_THROW((void)readPhotoMeta(Bytes{}), InvalidInput);
    EXPECT_THROW((void)readPhotoMeta(text("not an image at all")), InvalidInput);
    EXPECT_THROW((void)readPhotoMeta(Bytes{0xFF, 0xD8, 0xFF, 0xD9}), InvalidInput);   // SOI, EOI: no frame header
    EXPECT_THROW((void)readPhotoMeta(pngHeader(0, 10)), InvalidInput);
    // A frame header of zero height (the DNL form) gives no size here.
    auto dnl = jpegOf(24, 16);
    for (std::size_t i = 2; i + 8 < dnl.size(); ++i)
        if (dnl[i] == 0xFF && dnl[i + 1] == 0xC0) {
            dnl[i + 5] = 0;
            dnl[i + 6] = 0;
            break;
        }
    EXPECT_THROW((void)readPhotoMeta(dnl), InvalidInput);
}

// ── malformed Exif: never more than the fields that parsed, never a crash or a large allocation ─────────────

TEST(PhotoMetaMalformed, EachDefectCostsOnlyWhatItTouches) {
    for (const bool le : {true, false}) {
        SCOPED_TRACE(le ? "II" : "MM");
        const TiffBuilder t{le};
        const auto good = t.build(t.cameraIfd0(), t.cameraExif());
        const auto patched = [&](Bytes tiff, const std::size_t at, const Bytes& value) {
            std::copy(value.begin(), value.end(), tiff.begin() + static_cast<std::ptrdiff_t>(at));
            return tiff;
        };
        const auto withExifIfd = [&](const Ifd& exif) { return t.build(t.cameraIfd0(), exif); };
        const auto replaced = [&](const uint16_t tag, const Field& f) {
            auto exif = t.cameraExif();
            for (auto& e : exif)
                if (e.tag == tag) e = f;
            return withExifIfd(exif);
        };
        // Where the Exif sub-IFD pointer's value sits: the 4th entry of IFD0 (8 + 2 + 3*12 + 8).
        const std::size_t exifPointerValue = 8 + 2 + 3 * 12 + 8;
        const std::size_t ifd0Count = 8;

        struct Case {
            std::string name;
            Bytes tiff;
            std::set<std::string> keys;   // besides width and height
        };
        const std::set<std::string> ifd0Keys{"make", "model"};
        const std::set<std::string> all{"make", "model", "lens", "taken_at", "iso", "exposure_time", "f_number",
                                        "focal_length_mm"};
        const auto without = [&all](std::initializer_list<std::string> gone) {
            auto k = all;
            for (const auto& g : gone) k.erase(g);
            return k;
        };
        const std::vector<Case> cases = {
            {"too short for a header", Bytes(good.begin(), good.begin() + 6), {}},
            {"wrong byte-order mark", patched(good, 0, {'I', 'M'}), {}},
            {"no byte-order mark", patched(good, 0, {'X', 'X'}), {}},
            {"wrong magic", patched(good, 2, t.u16(43)), {}},
            {"IFD0 offset past the segment", patched(good, 4, t.u32(0x7FFFFFF0)), {}},
            {"IFD0 offset inside the header", patched(good, 4, t.u32(2)), {}},
            {"IFD0 entry table past the segment", patched(good, ifd0Count, t.u16(0xFFFF)), {}},
            {"IFD0 with no entries", patched(good, ifd0Count, t.u16(0)), {}},
            {"Exif pointer past the segment", patched(good, exifPointerValue, t.u32(0xFFFFFFF0)), ifd0Keys},
            {"Exif pointer inside the header", patched(good, exifPointerValue, t.u32(4)), ifd0Keys},
            {"Exif pointer back at IFD0 (no loop)", patched(good, exifPointerValue, t.u32(8)), ifd0Keys},
            {"Exif pointer of the wrong type",
             [&] {
                 auto ifd0 = t.cameraIfd0();
                 ifd0.push_back({0x8769, 3, 1, t.u16(60), std::nullopt});
                 return t.build(ifd0);
             }(),
             ifd0Keys},
            {"string value offset past the segment",
             [&] {
                 auto ifd0 = t.cameraIfd0();
                 ifd0[0].offset = 0xFFFFFF00;
                 return t.build(ifd0, t.cameraExif());
             }(),
             without({"make"})},
            {"string count of four billion (never allocated)",
             [&] {
                 auto ifd0 = t.cameraIfd0();
                 ifd0[1].count = 0xFFFFFFFF;
                 ifd0[1].offset = 60;
                 return t.build(ifd0, t.cameraExif());
             }(),
             without({"model"})},
            {"string of the wrong type", [&] {
                 auto ifd0 = t.cameraIfd0();
                 ifd0[0].type = 7;   // UNDEFINED
                 return t.build(ifd0, t.cameraExif());
             }(), without({"make"})},
            {"rational with a zero denominator", replaced(0x829A, t.rational(0x829A, 1, 0)), without({"exposure_time"})},
            {"rational of zero", replaced(0x829D, t.rational(0x829D, 0, 10)), without({"f_number"})},
            {"rational stored as a SHORT", replaced(0x920A, t.shortTag(0x920A, 50)), without({"focal_length_mm"})},
            {"rational offset wrapping around", [&] {
                 auto f = t.rational(0x829A, 1, 250);
                 f.offset = 0xFFFFFFFC;
                 return replaced(0x829A, f);
             }(), without({"exposure_time"})},
            {"implausible focal length", replaced(0x920A, t.rational(0x920A, 0xFFFFFFFF, 1)), without({"focal_length_mm"})},
            {"ISO of zero", replaced(0x8827, t.shortTag(0x8827, 0)), without({"iso"})},
            {"ISO as a RATIONAL", replaced(0x8827, t.rational(0x8827, 400, 1)), without({"iso"})},
            {"blank original date-time", replaced(0x9003, t.ascii(0x9003, "    :  :     :  :  ")), without({"taken_at"})},
            {"ISO-style original date-time", replaced(0x9003, t.ascii(0x9003, "2024-05-06T07:08:09")), without({"taken_at"})},
            {"month thirteen", replaced(0x9003, t.ascii(0x9003, "2024:13:06 07:08:09")), without({"taken_at"})},
            {"lens of control characters only", replaced(0xA434, t.ascii(0xA434, "\x01\x02\x7F\x1B")), without({"lens"})},
            {"Exif entry table past the segment",
             [&] {
                 auto tiff = good;
                 const uint32_t exifAt = 8 + TiffBuilder::blockSize([&] {
                     auto ifd0 = t.cameraIfd0();
                     ifd0.push_back(t.longTag(0x8769, 0));
                     return ifd0;
                 }());
                 return patched(tiff, exifAt, t.u16(0x7FFF));
             }(),
             ifd0Keys},
        };
        ASSERT_GE(cases.size(), 12u);
        for (const auto& c : cases) {
            SCOPED_TRACE(c.name);
            const auto meta = readPhotoMeta(withExif(jpegOf(24, 16), c.tiff));
            auto expected = c.keys;
            expected.insert({"width", "height"});
            EXPECT_EQ(keysOf(doc(meta)), expected) << doc(meta).dump();
            EXPECT_EQ(meta.width, 24u);
            EXPECT_EQ(meta.height, 16u);
            const auto direct = parseExifTiff(c.tiff);   // the parser alone, without the JPEG around it
            EXPECT_EQ(direct.make.has_value(), c.keys.contains("make"));
            EXPECT_EQ(direct.exposureTime.has_value(), c.keys.contains("exposure_time"));
        }
    }
}

TEST(PhotoMetaMalformed, StringsAreCappedAndPrintableAsciiOnly) {
    const TiffBuilder t;
    const std::string longName(200, 'L');
    const auto meta = readPhotoMeta(withExif(
        jpegOf(24, 16), t.build({t.ascii(0x010F, "  Ca\tn\xC3\xA9on\x01  "), t.ascii(0x0110, longName)},
                                {t.ascii(0xA434, std::string("Lens\0Hidden tail", 16))})));
    EXPECT_EQ(meta.make, "Canon");                              // tab, UTF-8 bytes and control bytes stripped, trimmed
    EXPECT_EQ(meta.model, std::string(kPhotoMetaMaxString, 'L'));   // cut at 64 bytes
    EXPECT_EQ(meta.lens, "Lens");                               // ends at the first NUL
}

TEST(PhotoMetaMalformed, IsoAboveTheShortRangeComesFromIsoSpeed) {
    const TiffBuilder t;
    const auto high = readPhotoMeta(withExif(
        jpegOf(24, 16), t.build(t.cameraIfd0(), {t.shortTag(0x8827, 65535), t.longTag(0x8833, 204800)})));
    EXPECT_EQ(high.iso, 204800u);
    const auto saturated = readPhotoMeta(withExif(jpegOf(24, 16), t.build(t.cameraIfd0(), {t.shortTag(0x8827, 65535)})));
    EXPECT_EQ(saturated.iso, 65535u);
    const auto duplicate = readPhotoMeta(
        withExif(jpegOf(24, 16), t.build({t.ascii(0x010F, "First"), t.ascii(0x010F, "Second")})));
    EXPECT_EQ(duplicate.make, "First");
}

TEST(PhotoMetaMalformed, BrokenSegmentsStopTheWalk) {
    const TiffBuilder t;
    const auto tiff = t.build(t.cameraIfd0(), t.cameraExif());
    // The Exif segment runs past the end of the file: nothing after it can be trusted, the frame header included.
    auto truncated = withExif(jpegOf(24, 16), tiff);
    truncated.resize(4 + 6 + tiff.size() - 3);
    EXPECT_THROW((void)readPhotoMeta(truncated), InvalidInput);
    EXPECT_FALSE(scanJpeg(truncated).exif.make);
    // A length below two.
    EXPECT_FALSE(scanJpeg(withExif(jpegOf(24, 16), tiff, -static_cast<int>(tiff.size()) - 7)).width);
    // The segment claims 8 bytes less than it has: the walk lands inside it and stops (no frame header found).
    EXPECT_THROW((void)readPhotoMeta(withExif(jpegOf(24, 16), tiff, -8)), InvalidInput);
    // Fill bytes before a marker are skipped.
    auto filled = jpegOf(24, 16);
    filled.insert(filled.begin() + 2, {0xFF, 0xFF, 0xFF});
    EXPECT_EQ(readPhotoMeta(filled).width, 24u);
    // Thousands of empty segments before the frame header: the walk gives up instead of running on.
    Bytes many{0xFF, 0xD8};
    for (int i = 0; i < 5000; ++i) many.insert(many.end(), {0xFF, 0xFE, 0x00, 0x02});
    const auto image = jpegOf(24, 16);
    many.insert(many.end(), image.begin() + 2, image.end());
    EXPECT_THROW((void)readPhotoMeta(many), InvalidInput);
}

// ── no location, no serial numbers, no names ──────────────────────────────────────────────────────────────

TEST(PhotoMetaPrivacy, LocationSerialsAndNamesNeverLeaveTheFile) {
    for (const bool le : {true, false}) {
        SCOPED_TRACE(le ? "II" : "MM");
        const TiffBuilder t{le};
        auto ifd0 = t.cameraIfd0();
        ifd0.push_back(t.ascii(0x010E, "Description of Jane's house"));   // ImageDescription
        ifd0.push_back(t.ascii(0x013B, "Jane Owner"));                     // Artist
        ifd0.push_back(t.ascii(0x8298, "Copyright Jane Owner"));
        auto exif = t.cameraExif();
        exif.push_back(t.ascii(0xA430, "Jane Owner"));              // CameraOwnerName
        exif.push_back(t.ascii(0xA431, "BODY-SERIAL-0042"));        // BodySerialNumber
        exif.push_back(t.ascii(0xA435, "LENS-SERIAL-0042"));        // LensSerialNumber
        exif.push_back(t.ascii(0xA420, "UNIQUE-IMAGE-ID-0042"));    // ImageUniqueID
        const Ifd gps{t.ascii(0x0001, "N"), t.rational(0x0002, 48, 1), t.ascii(0x0003, "E"),
                      t.rational(0x0004, 11, 1), t.ascii(0x001D, "2024:05:06")};
        const auto xmp = std::string("http://ns.adobe.com/xap/1.0/") + '\0' +
                         "<exif:GPSLatitude>48,8N</exif:GPSLatitude>";
        const auto file = withSegment(withExif(jpegOf(24, 16), t.build(ifd0, exif, gps)), 0xE1, text(xmp));

        const auto j = doc(readPhotoMeta(file));
        EXPECT_EQ(keysOf(j), kAllowedKeys) << j.dump();   // the full camera set, and nothing else
        const auto dump = j.dump();
        for (const char* secret : {"Jane", "SERIAL", "UNIQUE", "GPS", "48", "house"})
            EXPECT_EQ(dump.find(secret), std::string::npos) << secret << " in " << dump;
    }
}

// ── the RAW helper's report, re-checked ──────────────────────────────────────────────────────────────────

TEST(PhotoMetaReport, OnlyWhitelistedWellTypedFieldsSurvive) {
    const nlohmann::json report{{"width", 6000},
                                {"height", 4000},
                                {"make", "Panasonic"},
                                {"model", std::string(100, 'M')},
                                {"lens", "LUMIX G 25/F1.7\x01"},
                                {"taken_at", "2024:05:06 07:08:09"},
                                {"iso", 199.6},
                                {"exposure_time", 0.5},
                                {"f_number", 1.7},
                                {"focal_length_mm", 25},
                                {"latitude", 48.1},
                                {"gps", {{"lat", 48.1}}},
                                {"serial", "BODY-SERIAL"},
                                {"artist", "Jane Owner"},
                                {"orientation", 6}};
    const auto meta = photoMetaFromReport(report);
    ASSERT_TRUE(meta);
    const auto j = doc(*meta);
    EXPECT_EQ(keysOf(j), kAllowedKeys) << j.dump();
    EXPECT_EQ(j["model"], std::string(kPhotoMetaMaxString, 'M'));
    EXPECT_EQ(j["lens"], "LUMIX G 25/F1.7");
    EXPECT_EQ(j["iso"], 200);
    EXPECT_EQ(j["focal_length_mm"], 25.0);
    EXPECT_EQ(meta->orientation, 1);   // the helper's width and height are already as displayed

    // Wrong types, ranges and formats drop just that field.
    const auto dropped = photoMetaFromReport({{"width", 10}, {"height", 20}, {"make", 42}, {"iso", -5},
                                              {"exposure_time", "1/250"}, {"f_number", 0}, {"taken_at", "yesterday"},
                                              {"focal_length_mm", 1e300}, {"lens", ""}});
    ASSERT_TRUE(dropped);
    EXPECT_EQ(doc(*dropped), (nlohmann::json{{"width", 10}, {"height", 20}}));

    // No valid size, no document.
    for (const auto& bad : std::vector<nlohmann::json>{
             nullptr, nlohmann::json::array({1, 2}), {{"width", 10}}, {{"width", 0}, {"height", 5}},
             {{"width", -3}, {"height", 5}}, {{"width", 10.5}, {"height", 5}}, {{"width", "10"}, {"height", 5}},
             {{"width", 5'000'000}, {"height", 5}}}) {
        SCOPED_TRACE(bad.dump());
        EXPECT_FALSE(photoMetaFromReport(bad));
    }
}

// ── the reader path reads headers, never the image ───────────────────────────────────────────────────────

TEST(PhotoMetaReader, OnlySegmentHeadersExifAndTheFrameHeaderAreRead) {
    const TiffBuilder t;
    auto file = withExif(jpegOf(64, 48), t.build(t.cameraIfd0(6), t.cameraExif()));
    // 3 MiB of APP2 segments (an ICC profile, a phone's depth map) ahead of Exif and the frame header.
    Bytes app2(65533, 0x5A);
    for (int i = 0; i < 48; ++i) file = withSegment(file, 0xE2, app2);
    uint64_t bytesRead = 0, calls = 0;
    const ByteReader reader = [&](const uint64_t offset, const std::span<uint8_t> out) -> std::size_t {
        ++calls;
        if (offset >= file.size()) return 0;
        const auto n = std::min<uint64_t>(out.size(), file.size() - offset);
        std::copy_n(file.begin() + static_cast<std::ptrdiff_t>(offset), n, out.begin());
        bytesRead += n;
        return static_cast<std::size_t>(n);
    };
    const auto meta = readPhotoMeta(reader, file.size());
    EXPECT_EQ(doc(meta), doc(readPhotoMeta(file)));
    EXPECT_EQ(meta.width, 48u);    // orientation 6 turns 64x48 upright
    EXPECT_EQ(meta.make, "Canon");
    EXPECT_LT(bytesRead, 4096u) << "read " << bytesRead << " of " << file.size() << " bytes in " << calls << " calls";
}

// ── how the kind is announced and authorized ─────────────────────────────────────────────────────────────

TEST(PhotoMetaPlan, PhotosAndRawsListTheKindWithThePreviewsAccess) {
    for (const auto& [name, mime] : std::vector<std::pair<std::string, std::optional<std::string>>>{
             {"a.jpg", "image/jpeg"}, {"b.png", "image/png"}, {"c.gif", "image/gif"}, {"d.bmp", "image/bmp"},
             {"e.ppm", "image/x-portable-pixmap"}, {"P1000123.RW2", "application/octet-stream"},
             {"f.nef", "image/tiff"}}) {
        SCOPED_TRACE(name);
        const auto plan = classify(name, mime);
        EXPECT_EQ(plan.derived, std::vector<std::string>{"image-meta-json"});
        nlohmann::json j = plan;
        EXPECT_EQ(j["derived"], nlohmann::json::array({"image-meta-json"}));
        EXPECT_EQ(j["requires"], "preview");
    }
    for (const auto& [name, mime] : std::vector<std::pair<std::string, std::string>>{
             {"doc.pdf", "application/pdf"}, {"clip.mp4", "video/mp4"}, {"v.svg", "image/svg+xml"},
             {"w.webp", "image/webp"}, {"scan.tif", "image/tiff"}}) {
        SCOPED_TRACE(name);
        const auto plan = classify(name, mime);
        EXPECT_EQ(std::ranges::find(plan.derived, "image-meta-json"), plan.derived.end());
    }
    EXPECT_EQ(derivedKindCapability("image-meta-json"), Capability::Preview);   // whoever sees the preview
    EXPECT_EQ(derivedKindCapability("probe-json"), Capability::Download);
    EXPECT_TRUE(derive::kindKnown("image-meta-json"));
    EXPECT_EQ(derive::helperFor("image-meta-json"), derive::kRawHelper);   // for RAWs; other stills need none
    EXPECT_EQ(derive::generatorVersion("image-meta-json"), 1u);
}

}
