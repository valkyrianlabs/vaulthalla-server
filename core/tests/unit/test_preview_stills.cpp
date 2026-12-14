// Camera RAW and video stills (#544, #545): the preview plan gives both a thumbnail, their still comes from a sandboxed
// helper (preview/render/Still.hpp), and from there they go through the photo render path: decoded, turned upright,
// fitted, cached, and served by the same thumbnail and large-render routes.
//
// Plain tests: classification and orientation. DB-backed tests (skip without VH_TEST_DB_*) drive the render service
// with the protocol-speaking fake helper (core/tests/helpers/fake_derive_helper.cpp) in place of
// vaulthalla-preview-media and vaulthalla-preview-raw: no libav or LibRaw involved, one short process per still.
#include "../helpers/db_suite.hpp"

#include "concurrency/ThreadPoolManager.hpp"
#include "config/Config.hpp"
#include "config/Registry.hpp"
#include "fs/Filesystem.hpp"
#include "fs/model/File.hpp"
#include "rbac/identities/User.hpp"
#include "ops/Vaults.hpp"
#include "preview/FilePlan.hpp"
#include "preview/contract/Plan.hpp"
#include "preview/derive/Runner.hpp"
#include "preview/render/Raster.hpp"
#include "preview/render/Service.hpp"
#include "preview/render/Still.hpp"
#include "runtime/Deps.hpp"
#include "storage/Engine.hpp"
#include "storage/Manager.hpp"
#include "vault/model/Vault.hpp"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <turbojpeg.h>

#include <array>
#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

#include <unistd.h>

namespace vh::preview::test_stills {

namespace {

using contract::Capability;
using contract::classify;
using contract::isCameraRawExtension;
using contract::PreviewKind;
using contract::StillSource;

std::string tag() {
    return std::to_string(::getpid()) + "_" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count() % 1'000'000'000);
}

// Left half red, right half blue.
std::vector<uint8_t> twoToneJpeg(const int w, const int h) {
    std::vector<uint8_t> rgb(static_cast<std::size_t>(w) * h * 3);
    for (int y = 0; y < h; ++y)
        for (int x = 0; x < w; ++x) {
            auto* p = &rgb[(static_cast<std::size_t>(y) * w + x) * 3];
            p[0] = x < w / 2 ? 230 : 10;
            p[1] = 10;
            p[2] = x < w / 2 ? 10 : 230;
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

// An ISO BMFF `ftyp` box (brand isom), which is all libmagic needs to call the bytes video/mp4, in front of `marker`
// (the fake helper drops the box before reading its marker).
std::string isoMedia(const std::string& marker) {
    return std::string("\0\0\0\x18" "ftyp" "isom" "\0\0\x02\0" "isom" "iso2", 24) + marker;
}

bool reddish(const std::array<uint8_t, 3>& p) { return p[0] > 150 && p[2] < 100; }
bool bluish(const std::array<uint8_t, 3>& p) { return p[2] > 150 && p[0] < 100; }

std::array<uint8_t, 3> at(const render::Raster& r, const uint32_t x, const uint32_t y) {
    const auto* p = &r.rgb[(static_cast<std::size_t>(y) * r.width + x) * 3];
    return {p[0], p[1], p[2]};
}

}

// ── plan ─────────────────────────────────────────────────────────────────────────────────────────────────

TEST(PreviewStillsPlan, CameraRawsRenderLikePhotosWhateverLibmagicCalledThem) {
    // RW2 and CR3 sniff as application/octet-stream, TIFF-based RAWs as image/tiff, old files may have no MIME.
    for (const auto& [name, mime] : std::vector<std::pair<std::string, std::optional<std::string>>>{
             {"P1000123.RW2", "application/octet-stream"}, {"a.rw2", std::nullopt}, {"b.NEF", "image/tiff"},
             {"c.arw", "image/tiff"}, {"d.dng", "image/tiff"}, {"e.cr3", "application/octet-stream"},
             {"f.cr3", "video/mp4"}, {"g.orf", "image/x-olympus-orf"}, {"h.raf", "image/x-fuji-raf"},
             {"no-extension", "image/x-canon-cr2"}}) {
        SCOPED_TRACE(name);
        const auto plan = classify(name, mime);
        EXPECT_EQ(plan.kind, PreviewKind::RenderedImage);
        EXPECT_EQ(plan.renderer, "image");   // the console's ordinary image viewer and grid thumbnails
        EXPECT_EQ(plan.capability, Capability::Preview);
        EXPECT_TRUE(plan.thumbnail);
        EXPECT_EQ(plan.still, StillSource::CameraRaw);
    }
    // Content that decodes as a photo is decoded as one, whatever its name; a plain TIFF stays unsupported.
    EXPECT_EQ(classify("renamed.dng", std::string("image/jpeg")).still, StillSource::Decoded);
    EXPECT_EQ(classify("scan.tif", std::string("image/tiff")).kind, PreviewKind::Unsupported);
    EXPECT_TRUE(isCameraRawExtension(".rw2"));
    EXPECT_FALSE(isCameraRawExtension(".raw"));
}

TEST(PreviewStillsPlan, VideosHaveAPosterThumbnailAndKeepPlayingFromTheOriginal) {
    for (const auto& [name, mime] : std::vector<std::pair<std::string, std::string>>{
             {"clip.mp4", "video/mp4"}, {"IMG_0001.MOV", "video/quicktime"}, {"x.mkv", "video/x-matroska"}}) {
        SCOPED_TRACE(name);
        const auto plan = classify(name, mime);
        EXPECT_EQ(plan.kind, PreviewKind::NativeMedia);
        EXPECT_EQ(plan.renderer, "video");
        EXPECT_EQ(plan.capability, Capability::Download);
        EXPECT_TRUE(plan.thumbnail);
        EXPECT_EQ(plan.still, StillSource::VideoPoster);
        EXPECT_EQ(plan.derived.front(), "poster-jpg");
        nlohmann::json j = plan;
        EXPECT_EQ(j["thumbnail"], true);
        EXPECT_FALSE(j.contains("still"));   // server-internal
    }
    const auto audio = classify("song.mp3", std::string("audio/mpeg"));
    EXPECT_FALSE(audio.thumbnail);
    EXPECT_EQ(audio.still, StillSource::None);
    EXPECT_EQ(classify("photo.jpg", std::string("image/jpeg")).still, StillSource::Decoded);
}

TEST(PreviewStillsPlan, StillHelpers) {
    EXPECT_EQ(render::stillHelper(StillSource::VideoPoster), derive::kMediaHelper);
    EXPECT_EQ(render::stillHelper(StillSource::CameraRaw), derive::kRawHelper);
    EXPECT_EQ(render::stillHelper(StillSource::Decoded), "");
    EXPECT_TRUE(render::stillAvailable(StillSource::Decoded));
    EXPECT_FALSE(render::stillAvailable(StillSource::None));
}

// ── orientation ──────────────────────────────────────────────────────────────────────────────────────────

TEST(PreviewStillsOrient, AllEightExifOrientationsLandUpright) {
    // A 3x2 raster whose pixels are numbered 0..5 row by row (value in the red channel).
    const auto source = [] {
        render::Raster r;
        r.width = 3;
        r.height = 2;
        for (uint8_t i = 0; i < 6; ++i) r.rgb.insert(r.rgb.end(), {i, 0, 0});
        return r;
    };
    const auto values = [](const render::Raster& r) {
        std::vector<int> v;
        for (std::size_t i = 0; i < r.rgb.size(); i += 3) v.push_back(r.rgb[i]);
        return v;
    };
    // Stored  0 1 2   EXIF 6 means the camera was turned 90° clockwise: the upright image has the old left
    //         3 4 5   column (3 over 0... read bottom-up) as its top row.
    const std::vector<std::tuple<int, uint32_t, std::vector<int>>> cases = {
        {1, 3, {0, 1, 2, 3, 4, 5}},
        {2, 3, {2, 1, 0, 5, 4, 3}},
        {3, 3, {5, 4, 3, 2, 1, 0}},
        {4, 3, {3, 4, 5, 0, 1, 2}},
        {5, 2, {0, 3, 1, 4, 2, 5}},
        {6, 2, {3, 0, 4, 1, 5, 2}},
        {7, 2, {5, 2, 4, 1, 3, 0}},
        {8, 2, {2, 5, 1, 4, 0, 3}},
        {9, 3, {0, 1, 2, 3, 4, 5}},   // out of range: unchanged
    };
    for (const auto& [orientation, width, expected] : cases) {
        SCOPED_TRACE(orientation);
        const auto r = render::orient(source(), orientation);
        EXPECT_EQ(r.width, width);
        EXPECT_EQ(r.height, 6 / width);
        EXPECT_EQ(values(r), expected);
    }
}

// ── render service with helper stills (DB) ───────────────────────────────────────────────────────────────

class PreviewStillsDbTest : public vh::test::db::Suite {
protected:
    inline static std::shared_ptr<rbac::identities::User> admin;

    std::shared_ptr<storage::Engine> engine;
    config::Config original;
    std::filesystem::path fakeHelpers, noHelpers;
    bool poolsWereRunning = false;

    static void SetUpTestSuite() {
        if (setUpDbSuite("test_preview_stills")) admin = superUser;
    }

    static void TearDownTestSuite() { tearDownDbSuite(); }

    void SetUp() override {
        Suite::SetUp();
        if (IsSkipped()) return;
        original = config::Registry::get();
        // No thumbnail pool unless a test starts one: what an upload queues (enqueueThumbnails) would otherwise race
        // the states these tests read, depending on which suite of this process left the pools running.
        poolsWereRunning = concurrency::ThreadPoolManager::instance().running();
        concurrency::ThreadPoolManager::instance().shutdown();
        render::resetStillHelperStateForTesting();
        fakeHelpers = root / ("helpers_" + tag());
        noHelpers = root / ("nohelpers_" + tag());
        std::filesystem::create_directories(fakeHelpers);
        std::filesystem::create_directories(noHelpers);
        std::filesystem::create_symlink(VH_TEST_FAKE_HELPER, fakeHelpers / std::string(derive::kMediaHelper));
        std::filesystem::create_symlink(VH_TEST_FAKE_HELPER, fakeHelpers / std::string(derive::kRawHelper));
        useHelpers(fakeHelpers);

        const auto vault = ops::vaults::create(admin, {.name = "ps_" + tag(), .type = vault::model::VaultType::Local});
        engine = runtime::Deps::get().storageManager->getEngine(vault->id);
        ASSERT_TRUE(engine);
    }

    void TearDown() override {
        if (skipTests) return;
        (void)render::waitForFlightsForTesting();
        auto& pools = concurrency::ThreadPoolManager::instance();
        if (poolsWereRunning) pools.init();   // fresh, as the suite found them
        else pools.shutdown();                // stopped pools refuse work, which the render service does itself
        render::resetStillHelperStateForTesting();
        config::Registry::set(original);
    }

    static void useHelpers(const std::filesystem::path& dir) {
        auto c = config::Registry::get();
        c.preview.derive.helper_dir = dir;
        c.preview.derive.wall_timeout_seconds = 30;
        c.caching.thumbnails.sizes = {128, 256, 512};
        config::Registry::set(c);
    }

    // A file whose bytes the fake helper turns into a still: "FAKE-STILL <orientation>\n" + JPEG.
    std::shared_ptr<fs::model::File> write(const std::string& path, const std::string& head,
                                           const std::vector<uint8_t>& image = {},
                                           const std::optional<std::string>& mime = std::nullopt) {
        std::vector<uint8_t> bytes(head.begin(), head.end());
        bytes.insert(bytes.end(), image.begin(), image.end());
        auto file = fs::Filesystem::createFile({.path = path,
                                                .fuse_path = engine->vaultPathToFusePath(path),
                                                .buffer = bytes,
                                                .engine = engine,
                                                .user = admin,
                                                .overwrite = true});
        if (mime) file->mime_type = mime;   // libmagic can't call these bytes a video; the plan follows the record
        return file;
    }

    render::ThumbnailState state(const std::shared_ptr<fs::model::File>& file, const uint32_t size = 128) const {
        return render::thumbnailStates(engine, {file}, size).front();
    }

    render::Raster thumbnail(const std::shared_ptr<fs::model::File>& file, const uint32_t size = 128) const {
        const auto hit = render::cached(engine, file, {.size = size, .page = 0});
        if (!hit) throw std::runtime_error("no cached thumbnail");
        return render::decodeImage(hit->jpeg, size, render::limitsFromConfig());
    }
};

TEST_F(PreviewStillsDbTest, ARawStillBecomesUprightThumbnailsAndAnUprightLargeRender) {
    const auto shot = write("/P1000123.RW2", "FAKE-STILL 6\n", twoToneJpeg(96, 48));
    ASSERT_EQ(planFor(*shot).still, StillSource::CameraRaw);
    EXPECT_EQ(state(shot), render::ThumbnailState::Missing);

    render::generateThumbnails(engine, shot);
    ASSERT_EQ(state(shot), render::ThumbnailState::Ready);
    const auto thumb = thumbnail(shot);
    // Turned 90° clockwise: the stored left half (red) is now on top, and the 96x48 preview stands 48x96.
    EXPECT_EQ(thumb.width, 48u);
    EXPECT_EQ(thumb.height, 96u);
    EXPECT_TRUE(reddish(at(thumb, 24, 10))) << int(at(thumb, 24, 10)[0]);
    EXPECT_TRUE(bluish(at(thumb, 24, 85))) << int(at(thumb, 24, 85)[2]);

    // The large render (the viewer's /preview?size=1024) is served from the same pipeline.
    const auto large = render::render(engine, shot, {.size = 1024, .page = 0});
    const auto decoded = render::decodeImage(large.jpeg, 1024, render::limitsFromConfig());
    EXPECT_EQ(decoded.width, 48u);
    EXPECT_EQ(decoded.height, 96u);
}

TEST_F(PreviewStillsDbTest, AVideoPosterIsTheThumbnailAndOneHelperRunFillsEverySize) {
    const auto clip = write("/clip.mp4", "FAKE-STILL 1\n", twoToneJpeg(640, 360), "video/mp4");
    ASSERT_EQ(planFor(*clip).still, StillSource::VideoPoster);
    const auto before = render::decodesForTesting();
    const auto large = render::render(engine, clip, {.size = 512, .page = 0});
    EXPECT_FALSE(large.cacheHit);
    ASSERT_TRUE(render::waitForFlightsForTesting(std::chrono::seconds(10)));
    EXPECT_EQ(render::decodesForTesting(), before + 1);
    EXPECT_EQ(state(clip, 128), render::ThumbnailState::Ready);
    EXPECT_EQ(state(clip, 256), render::ThumbnailState::Ready);
    const auto thumb = thumbnail(clip, 256);
    EXPECT_EQ(thumb.width, 256u);
    EXPECT_EQ(thumb.height, 144u);
    EXPECT_TRUE(render::render(engine, clip, {.size = 512, .page = 0}).cacheHit);
    // Audio has no poster thumbnail.
    const auto song = write("/song.mp3", "FAKE-STILL 1\n", twoToneJpeg(32, 32), "audio/mpeg");
    EXPECT_THROW((void)render::render(engine, song, {.size = 128, .page = 0}), render::InvalidInput);
}

// desktop#35: an upload queues its thumbnails by the preview plan, with nothing asking for them. A MIME gate in front of
// the queue let only image/*, application/* and PDFs through, so videos, and RAWs libmagic files under something else
// (a CR3 is an ISO BMFF file and sniffs as video/mp4), had no thumbnail until a client requested one.
TEST_F(PreviewStillsDbTest, AnUploadQueuesThumbnailsByThePlanWhateverLibmagicCalledTheFile) {
    concurrency::ThreadPoolManager::instance().init();   // the daemon's pools; TearDown puts back what SetUp found
    const auto clip = write("/clip.mp4", isoMedia("FAKE-STILL 1\n"), twoToneJpeg(640, 360));
    const auto shot = write("/IMG_0001.CR3", isoMedia("FAKE-STILL 6\n"), twoToneJpeg(96, 48));
    EXPECT_EQ(clip->mime_type.value_or(""), "video/mp4");
    EXPECT_EQ(shot->mime_type.value_or(""), "video/mp4");
    ASSERT_EQ(planFor(*clip).still, StillSource::VideoPoster);
    ASSERT_EQ(planFor(*shot).still, StillSource::CameraRaw);

    // Covers the queued tasks too, so this returns once both uploads' thumbnails are done (or failed).
    ASSERT_TRUE(render::waitForFlightsForTesting());
    for (const auto size : {128u, 256u, 512u}) {
        SCOPED_TRACE(size);
        EXPECT_EQ(state(clip, size), render::ThumbnailState::Ready);
        EXPECT_EQ(state(shot, size), render::ThumbnailState::Ready);
    }
    const auto poster = thumbnail(clip, 256);
    EXPECT_EQ(poster.width, 256u);
    EXPECT_EQ(poster.height, 144u);
    const auto raw = thumbnail(shot);   // upright: the 96x48 still turned 90° clockwise
    EXPECT_EQ(raw.width, 48u);
    EXPECT_EQ(raw.height, 96u);
    EXPECT_TRUE(reddish(at(raw, 24, 10))) << int(at(raw, 24, 10)[0]);
}

TEST_F(PreviewStillsDbTest, WithoutTheHelperNothingIsQueuedOrRememberedAndInstallingItHelps) {
    useHelpers(noHelpers);
    const auto shot = write("/a.rw2", "FAKE-STILL 1\n", twoToneJpeg(64, 48));
    EXPECT_FALSE(render::stillAvailable(StillSource::CameraRaw));
    EXPECT_FALSE(render::stillAvailable(StillSource::VideoPoster));
    EXPECT_THROW((void)render::render(engine, shot, {.size = 256, .page = 0}), render::ConverterUnavailable);
    render::enqueueThumbnails(engine, shot);   // a no-op: there is nothing that could make it
    ASSERT_TRUE(render::waitForFlightsForTesting(std::chrono::seconds(10)));
    EXPECT_EQ(state(shot), render::ThumbnailState::Missing);   // not Failed: the file is fine

    useHelpers(fakeHelpers);
    EXPECT_TRUE(render::stillAvailable(StillSource::CameraRaw));
    (void)render::render(engine, shot, {.size = 128, .page = 0});
    EXPECT_EQ(state(shot), render::ThumbnailState::Ready);
}

TEST_F(PreviewStillsDbTest, HelperFailuresSplitIntoTheFilesFaultAndTheHosts) {
    // The file's fault: remembered for this generation (the batch says `failed`, nobody asks again).
    const auto bad = write("/bad.rw2", "FAKE-INVALID\n");
    EXPECT_THROW((void)render::render(engine, bad, {.size = 256, .page = 0}), render::InvalidInput);
    EXPECT_EQ(state(bad), render::ThumbnailState::Failed);
    const auto crash = write("/crash.mp4", "FAKE-CRASH\n", {}, "video/mp4");
    EXPECT_THROW((void)render::render(engine, crash, {.size = 256, .page = 0}), render::InvalidInput);
    EXPECT_EQ(state(crash), render::ThumbnailState::Failed);

    // Transient trouble: reported failed for a short while, never persisted, and not started again meanwhile.
    const auto flaky = write("/flaky.rw2", "FAKE-INTERNAL\n");
    EXPECT_THROW((void)render::render(engine, flaky, {.size = 256, .page = 0}), std::runtime_error);
    EXPECT_EQ(state(flaky), render::ThumbnailState::Failed);
    const auto decodes = render::decodesForTesting();
    EXPECT_THROW((void)render::render(engine, flaky, {.size = 256, .page = 0}), std::runtime_error);
    EXPECT_EQ(render::decodesForTesting(), decodes);

    // The host's fault: a helper that can't confine itself is unavailable for every file, and nothing is remembered.
    const auto unconfined = write("/unconfined.rw2", "FAKE-NOSANDBOX\n");
    EXPECT_THROW((void)render::render(engine, unconfined, {.size = 256, .page = 0}), render::ConverterUnavailable);
    EXPECT_FALSE(render::stillAvailable(StillSource::CameraRaw));
    EXPECT_TRUE(render::stillAvailable(StillSource::VideoPoster));   // another helper
    EXPECT_EQ(state(unconfined), render::ThumbnailState::Missing);
}

}
