#include "log/Rotator.hpp"

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using vh::log::Rotator;

// A Mac: gzip is there, zstd is not. The rotated log is compressed all the same, and keeps its owner-only mode.
TEST(LogRotatorTest, CompressesWithGzipWhereZstdIsMissing) {
    const auto root = fs::temp_directory_path() / ("vh-rotator-" + std::to_string(::getpid()));
    fs::remove_all(root);
    fs::create_directories(root / "bin");
    fs::create_directories(root / "logs");
    fs::create_symlink(fs::exists("/usr/bin/gzip") ? "/usr/bin/gzip" : "/bin/gzip", root / "bin" / "gzip");
    const auto active = root / "logs" / "audit.log";
    std::ofstream(active) << std::string(4096, 'a');
    fs::permissions(active, fs::perms::owner_read | fs::perms::owner_write);

    const std::string path = std::getenv("PATH") ? std::getenv("PATH") : "";
    ASSERT_EQ(::setenv("PATH", (root / "bin").c_str(), 1), 0);
    std::vector<std::string> said;
    Rotator::Options options;
    options.active_path = active;
    options.compression = Rotator::Compression::Zstd;
    options.diag_log = [&](const std::string_view line) { said.emplace_back(line); };
    Rotator(options).forceRotate();
    ::setenv("PATH", path.c_str(), 1);

    std::vector<fs::path> rotated;
    for (const auto& e : fs::directory_iterator(root / "logs"))
        if (e.path() != active && !e.path().string().ends_with(".lock")) rotated.push_back(e.path());
    ASSERT_EQ(rotated.size(), 1u);
    EXPECT_EQ(rotated[0].extension(), ".gz");
    EXPECT_LT(fs::file_size(rotated[0]), 4096u);
    EXPECT_EQ(fs::status(rotated[0]).permissions(), fs::perms::owner_read | fs::perms::owner_write);
    ASSERT_FALSE(said.empty());
    EXPECT_TRUE(said.back().ends_with(".gz")) << said.back();
    fs::remove_all(root);
}
