// Render-path bounds (decompression bombs are refused from the header, before any large allocation) and PDF
// rendering straight into packed RGB.
#include "preview/render/Raster.hpp"

#include <gtest/gtest.h>
#include <turbojpeg.h>

#include <array>
#include <cstdio>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace vh::preview::render::test_render {

namespace {
std::vector<uint8_t> jpeg(const int w, const int h, const bool progressive) {
    std::vector<uint8_t> rgb(static_cast<std::size_t>(w) * h * 3, 90);
    tjhandle tj = tjInitCompress();
    unsigned char* buf = nullptr;
    unsigned long size = 0;
    tjCompress2(tj, rgb.data(), w, 0, h, TJPF_RGB, &buf, &size, TJSAMP_420, 80, progressive ? TJFLAG_PROGRESSIVE : 0);
    std::vector<uint8_t> out(buf, buf + size);
    tjFree(buf);
    tjDestroy(tj);
    return out;
}

// A PDF file of `objects`, numbered from 1 in order (the first is the catalog), with its cross-reference table.
std::vector<uint8_t> pdfOf(const std::vector<std::string>& objects) {
    std::string pdf = "%PDF-1.4\n";
    std::vector<std::size_t> offsets;
    for (std::size_t i = 0; i < objects.size(); ++i) {
        offsets.push_back(pdf.size());
        pdf += std::to_string(i + 1) + " 0 obj\n" + objects[i] + "\nendobj\n";
    }
    const auto xref = pdf.size();
    pdf += "xref\n0 " + std::to_string(objects.size() + 1) + "\n0000000000 65535 f \n";
    for (const auto off : offsets) {
        char line[21];
        std::snprintf(line, sizeof line, "%010zu 00000 n \n", off);
        pdf += line;
    }
    pdf += "trailer\n<< /Size " + std::to_string(objects.size() + 1) + " /Root 1 0 R >>\nstartxref\n" +
           std::to_string(xref) + "\n%%EOF\n";
    return {pdf.begin(), pdf.end()};
}

std::string pdfStream(const std::string& dict, const std::string& data) {
    return "<< " + dict + "/Length " + std::to_string(data.size()) + " >>\nstream\n" + data + "\nendstream";
}

// One 600x100 pt page: red, green and blue path fills, then a 2x1 inline RGB image (orange, steel blue) scaled over
// the right half, so both the path and the image compositors are checked for channel order.
std::vector<uint8_t> colorBandsPdf() {
    const std::string content =
        "1 0 0 rg 0 0 100 100 re f 0 1 0 rg 100 0 100 100 re f 0 0 1 rg 200 0 100 100 re f "
        "q 300 0 0 100 300 0 cm BI /W 2 /H 1 /CS /RGB /BPC 8 ID " +
        std::string("\xff\x80\x00\x00\x40\xc0", 6) + " EI Q";  // explicit length: the pixels contain NULs
    return pdfOf({
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 100] /Contents 4 0 R >>",
        pdfStream("", content),
    });
}

// One 100x100 pt page filled by a 1x1 8-bit image with a Pattern color space, which PDF doesn't allow for images (ISO
// 32000-1, table 89). The same document as PDFium's testing/resources/image_pattern_colorspace.pdf.
std::vector<uint8_t> patternImagePdf() {
    return pdfOf({
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R /Resources << /XObject << /Im0 5 0 R >> >> >>",
        pdfStream("", "q 100 0 0 100 0 0 cm /Im0 Do Q"),
        pdfStream("/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace [/Pattern /DeviceRGB] ",
                  "abcd"),
    });
}

std::array<uint8_t, 3> pixelAt(const Raster& r, const double fx) {
    const auto x = static_cast<std::size_t>(fx * r.width);
    const auto i = (static_cast<std::size_t>(r.height / 2) * r.width + x) * 3;
    return {r.rgb[i], r.rgb[i + 1], r.rgb[i + 2]};
}
}

class PreviewRenderPdf : public ::testing::Test {
protected:
    inline static std::optional<PdfiumLibrary> pdfium;
    static void SetUpTestSuite() { pdfium.emplace(); }
    static void TearDownTestSuite() { pdfium.reset(); }
};

// PDFium renders into the packed RGB raster itself (24bpp + FPDF_REVERSE_BYTE_ORDER). An odd width makes the row
// stride (301 * 3 bytes) unaligned, and a channel-order regression would still produce a valid, wrongly tinted JPEG.
TEST_F(PreviewRenderPdf, PagesRenderStraightIntoRgbInTrueChannelOrder) {
    const auto pdf = colorBandsPdf();
    uint32_t pages = 0;
    const auto r = renderPdfPage(pdf, 0, 301, Limits{}, pages);
    EXPECT_EQ(pages, 1u);
    ASSERT_EQ(r.width, 301u);
    ASSERT_EQ(r.height, 50u);
    ASSERT_EQ(r.rgb.size(), 301u * 50u * 3u);
    EXPECT_EQ(pixelAt(r, 1.0 / 12), (std::array<uint8_t, 3>{255, 0, 0}));
    EXPECT_EQ(pixelAt(r, 3.0 / 12), (std::array<uint8_t, 3>{0, 255, 0}));
    EXPECT_EQ(pixelAt(r, 5.0 / 12), (std::array<uint8_t, 3>{0, 0, 255}));
    EXPECT_EQ(pixelAt(r, 7.0 / 12), (std::array<uint8_t, 3>{255, 128, 0}));
    EXPECT_EQ(pixelAt(r, 11.0 / 12), (std::array<uint8_t, 3>{0, 64, 192}));
    EXPECT_THROW((void)renderPdfPage(pdf, 1, 301, Limits{}, pages), InvalidInput);
}

// PDFium runs inside the daemon, so a failed CHECK in it ends the server, not just the preview. PDFium 156 raised SIGTRAP
// on this page (fixed upstream in bbb9926d), so one uploaded file was enough. A blank page and a refusal are both fine.
TEST_F(PreviewRenderPdf, AnImageWithAPatternColorSpaceDoesNotEndTheProcess) {
    uint32_t pages = 0;
    try {
        const auto r = renderPdfPage(patternImagePdf(), 0, 100, Limits{}, pages);
        EXPECT_EQ(r.width, 100u);
        EXPECT_EQ(r.height, 100u);
        EXPECT_EQ(r.rgb.size(), 100u * 100u * 3u);
    } catch (const InvalidInput&) {
        SUCCEED();
    }
}

TEST(PreviewRender, ProgressiveJpegsGetHalfThePixelBudgetBecauseTheirDecoderBuffersFullResolution) {
    const Limits limits{.maxSourceBytes = 64ull << 20, .maxPixels = 10'000'000, .maxDimension = 2048};
    const auto baseline = jpeg(4000, 2000, false);     // 8 MP
    const auto progressive = jpeg(4000, 2000, true);   // 8 MP > 10/2
    const auto small = decodeImage(baseline, 256, limits);
    EXPECT_LE(std::max(small.width, small.height), 1000u);  // DCT-scaled decode, not 4000 px wide
    EXPECT_THROW((void)decodeImage(progressive, 256, limits), LimitExceeded);
    EXPECT_NO_THROW((void)decodeImage(jpeg(2000, 2000, true), 256, limits));  // 4 MP progressive is fine
}

TEST(PreviewRender, HugeDeclaredDimensionsAreRefusedFromTheHeader) {
    const Limits limits{.maxSourceBytes = 64ull << 20, .maxPixels = 64'000'000, .maxDimension = 2048};
    auto bomb = jpeg(16, 16, false);
    // Patch the SOF0 frame header to claim 60000 x 60000.
    for (std::size_t i = 0; i + 9 < bomb.size(); ++i)
        if (bomb[i] == 0xFF && bomb[i + 1] == 0xC0) {
            bomb[i + 5] = 0xEA; bomb[i + 6] = 0x60;  // height 60000
            bomb[i + 7] = 0xEA; bomb[i + 8] = 0x60;  // width 60000
            break;
        }
    EXPECT_THROW((void)decodeImage(bomb, 256, limits), LimitExceeded);
}

TEST(PreviewRender, FormatsOutsideTheRenderSetAreNotParsedInTheDaemon) {
    const Limits limits{};
    const std::string hdr = "#?RADIANCE\nFORMAT=32-bit_rle_rgbe\n\n-Y 16 +X 16\n";
    EXPECT_THROW((void)decodeImage({reinterpret_cast<const uint8_t*>(hdr.data()), hdr.size()}, 64, limits), InvalidInput);
    const std::string psd = "8BPS\x00\x01";
    EXPECT_THROW((void)decodeImage({reinterpret_cast<const uint8_t*>(psd.data()), psd.size()}, 64, limits), InvalidInput);
}

TEST(PreviewRender, FitNeverUpscales) {
    Raster r{.rgb = std::vector<uint8_t>(10 * 5 * 3, 1), .width = 10, .height = 5};
    const auto out = fit(r, 1024);
    EXPECT_EQ(out.width, 10u);
    EXPECT_EQ(out.height, 5u);
}


// ── EXIF orientation of JPEG originals ──────────────────────────────────────────────────────────────────────

namespace {
// A 24x16 JPEG of six flat 8x8 blocks numbered 0..5 row by row (grey levels 0, 50, ... 250): aligned to the DCT grid
// and encoded 4:4:4 at high quality, so each block's centre decodes to its own level.
std::vector<uint8_t> numberedJpeg() {
    constexpr int w = 24, h = 16;
    std::vector<uint8_t> rgb(static_cast<std::size_t>(w) * h * 3);
    for (int y = 0; y < h; ++y)
        for (int x = 0; x < w; ++x) {
            const auto level = static_cast<uint8_t>(((y / 8) * 3 + x / 8) * 50);
            for (int c = 0; c < 3; ++c) rgb[(static_cast<std::size_t>(y) * w + x) * 3 + c] = level;
        }
    tjhandle tj = tjInitCompress();
    unsigned char* buf = nullptr;
    unsigned long size = 0;
    tjCompress2(tj, rgb.data(), w, 0, h, TJPF_RGB, &buf, &size, TJSAMP_444, 95, 0);
    std::vector<uint8_t> out(buf, buf + size);
    tjFree(buf);
    tjDestroy(tj);
    return out;
}

void put16(std::vector<uint8_t>& v, const uint32_t x, const bool le) {
    if (le) v.insert(v.end(), {static_cast<uint8_t>(x), static_cast<uint8_t>(x >> 8)});
    else v.insert(v.end(), {static_cast<uint8_t>(x >> 8), static_cast<uint8_t>(x)});
}

void put32(std::vector<uint8_t>& v, const uint32_t x, const bool le) {
    put16(v, le ? x & 0xFFFF : x >> 16, le);
    put16(v, le ? x >> 16 : x & 0xFFFF, le);
}

// The TIFF structure of an Exif segment: IFD0 at 8 with one entry, Orientation (0x0112) as `type`/`count`/`value`.
std::vector<uint8_t> tiff(const uint32_t value, const bool le, const uint32_t type = 3, const uint32_t count = 1) {
    std::vector<uint8_t> t;
    t.insert(t.end(), le ? std::initializer_list<uint8_t>{'I', 'I'} : std::initializer_list<uint8_t>{'M', 'M'});
    put16(t, 42, le);
    put32(t, 8, le);
    put16(t, 1, le);   // one entry
    put16(t, 0x0112, le);
    put16(t, type, le);
    put32(t, count, le);
    put16(t, value, le);
    put16(t, 0, le);
    put32(t, 0, le);   // no next IFD
    return t;
}

// `jpeg` with an APP1 segment of `payload` inserted after SOI; `lengthDelta` misstates the segment length.
std::vector<uint8_t> withApp1(const std::vector<uint8_t>& jpeg, const std::vector<uint8_t>& payload,
                              const int lengthDelta = 0) {
    std::vector<uint8_t> out(jpeg.begin(), jpeg.begin() + 2);
    const auto len = static_cast<uint32_t>(static_cast<int>(payload.size()) + 2 + lengthDelta);
    out.insert(out.end(), {0xFF, 0xE1, static_cast<uint8_t>(len >> 8), static_cast<uint8_t>(len)});
    out.insert(out.end(), payload.begin(), payload.end());
    out.insert(out.end(), jpeg.begin() + 2, jpeg.end());
    return out;
}

std::vector<uint8_t> exif(const std::vector<uint8_t>& tiffBytes) {
    std::vector<uint8_t> p{'E', 'x', 'i', 'f', 0, 0};
    p.insert(p.end(), tiffBytes.begin(), tiffBytes.end());
    return p;
}

// The block numbers of a decoded numbered JPEG, row by row, read from each 8x8 block's centre.
std::vector<int> blocks(const Raster& r) {
    std::vector<int> v;
    for (uint32_t by = 0; by < r.height / 8; ++by)
        for (uint32_t bx = 0; bx < r.width / 8; ++bx) {
            const auto level = r.rgb[((by * 8 + 4) * r.width + bx * 8 + 4) * 3];
            v.push_back((level + 25) / 50);
        }
    return v;
}
}

TEST(PreviewRenderExif, EveryOrientationTurnsAJpegOriginalUpright) {
    const auto plain = numberedJpeg();
    ASSERT_EQ(blocks(decodePhoto(plain, 64, Limits{})), (std::vector<int>{0, 1, 2, 3, 4, 5}));
    // Same expectations as orient() itself (test_preview_stills.cpp), through the Exif segment of the file.
    const std::vector<std::tuple<int, uint32_t, std::vector<int>>> cases = {
        {1, 24, {0, 1, 2, 3, 4, 5}}, {2, 24, {2, 1, 0, 5, 4, 3}}, {3, 24, {5, 4, 3, 2, 1, 0}},
        {4, 24, {3, 4, 5, 0, 1, 2}}, {5, 16, {0, 3, 1, 4, 2, 5}}, {6, 16, {3, 0, 4, 1, 5, 2}},
        {7, 16, {5, 2, 4, 1, 3, 0}}, {8, 16, {2, 5, 1, 4, 0, 3}},
    };
    for (const auto& [orientation, width, expected] : cases)
        for (const bool le : {true, false}) {
            SCOPED_TRACE(std::to_string(orientation) + (le ? " II" : " MM"));
            const auto file = withApp1(plain, exif(tiff(static_cast<uint32_t>(orientation), le)));
            EXPECT_EQ(jpegExifOrientation(file), orientation);
            const auto r = decodePhoto(file, 64, Limits{});
            EXPECT_EQ(r.width, width);
            EXPECT_EQ(r.height, 24 * 16 / width);
            EXPECT_EQ(blocks(r), expected);
        }
}

TEST(PreviewRenderExif, AnXmpSegmentBeforeTheExifOneIsSkipped) {
    const std::string xmp = "http://ns.adobe.com/xap/1.0/";
    const auto file = withApp1(withApp1(numberedJpeg(), exif(tiff(6, true))), {xmp.begin(), xmp.end()});
    EXPECT_EQ(jpegExifOrientation(file), 6);
}

TEST(PreviewRenderExif, MalformedExifMeansUpright) {
    const auto plain = numberedJpeg();
    EXPECT_EQ(jpegExifOrientation(plain), 1);   // no Exif
    EXPECT_EQ(jpegExifOrientation({}), 1);
    const std::vector<uint8_t> png{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    EXPECT_EQ(jpegExifOrientation(png), 1);

    const auto good = exif(tiff(6, true));
    const auto at = [](const std::vector<uint8_t>& bytes, const std::size_t i, const uint8_t v) {
        auto b = bytes;
        b[i] = v;
        return b;
    };
    const std::vector<std::pair<std::string, std::vector<uint8_t>>> bad = {
        // The segment's length runs past the end of the file.
        {"truncated file", [&] {
             auto f = withApp1(plain, good);
             f.resize(4 + good.size() - 3);
             return f;
         }()},
        // The segment ends before the entry: bytes after it (the image) are never read as Exif.
        {"entry outside the segment", withApp1(plain, good, -8)},
        {"segment too short for a header", withApp1(plain, {'E', 'x', 'i', 'f', 0, 0, 'I', 'I', 42})},
        {"length below two", withApp1(plain, good, -static_cast<int>(good.size()) - 1)},
        {"wrong byte-order mark", at(good, 6 + 1, 'M')},
        {"another byte-order mark", at(at(good, 6, 'X'), 6 + 1, 'X')},
        {"wrong magic", at(good, 6 + 2, 43)},
        {"IFD offset past the segment", at(good, 6 + 4, 200)},
        {"IFD offset inside the header", at(good, 6 + 4, 2)},
        {"entry count past the segment", at(good, 6 + 8, 50)},
        {"not a SHORT", exif(tiff(6, true, 4))},
        {"two values", exif(tiff(6, true, 3, 2))},
        {"orientation 0", exif(tiff(0, false))},
        {"orientation 9", exif(tiff(9, false))},
        {"orientation 0x0106 (high byte read as the value)", exif(tiff(0x0106, true))},
        {"not Exif", [&] { auto p = good; p[0] = 'e'; return p; }()},
    };
    for (const auto& [name, payload] : bad) {
        SCOPED_TRACE(name);
        // Payloads that are whole files are passed as they are; the rest go into an APP1 segment.
        const auto file = payload.size() > 2 && payload[0] == 0xFF && payload[1] == 0xD8 ? payload : withApp1(plain, payload);
        EXPECT_EQ(jpegExifOrientation(file), 1);
    }
    // A malformed segment leaves the decode as stored.
    const auto r = decodePhoto(withApp1(plain, at(good, 6 + 4, 200)), 64, Limits{});
    EXPECT_EQ(r.width, 24u);
    EXPECT_EQ(blocks(r), (std::vector<int>{0, 1, 2, 3, 4, 5}));
}

}
