// The two timestamp codecs: vl-rbac's (rbac/Timestamp.hpp, the rules set's own so it needs no database code) and the
// daemon's (db::encoding). vl-rbac tests its codec against written-out answers (tests/test_role_permissions.cpp); here
// the two are held to the same answers, and the daemon's printers to the same rule as the library's (no std::gmtime).
// Both tests came from test_role_permissions.cpp when that suite moved to vl-rbac.

#include "db/encoding/timestamp.hpp"
#include "rbac/Timestamp.hpp"

#include <gtest/gtest.h>

#include <ctime>
#include <string>

namespace vh::test_timestamp_encoding {

// The rules set keeps its own copy of the timestamp codec (rbac/Timestamp.hpp) so it needs no database code; it reads
// and prints exactly what db::encoding does.
TEST(RolePermissions, TimestampCodecMatchesTheDatabaseEncoding) {
    for (const std::string text : {"2026-01-02 03:04:05", "2026-01-02T03:04:05Z", "2026-01-02 03:04:05.123456+00",
                                   "2026-01-02 03:04:05+05:30", "2026-01-02 03:04:05.5-0700", "1999-12-31 23:59:59-08"}) {
        EXPECT_EQ(rbac::parseTimestamp(text), db::encoding::parsePostgresTimestamp(text)) << text;
        const auto ts = rbac::parseTimestamp(text);
        EXPECT_EQ(rbac::formatTimestamp(ts), db::encoding::timestampToString(ts)) << text;
    }
    for (const std::string bad : {"", "2026-01-02", "not a timestamp at all", "2026-01-02 03:04:05+x"}) {
        EXPECT_ANY_THROW((void)rbac::parseTimestamp(bad)) << bad;
        EXPECT_ANY_THROW((void)db::encoding::parsePostgresTimestamp(bad)) << bad;
    }
    EXPECT_EQ(rbac::formatTimestamp(std::time_t{0}), "1970-01-01T00:00:00Z");
}

// The daemon's own printers (db::encoding, the sibling of formatTimestamp) must not use std::gmtime either.
TEST(DbTimestampEncoding, FormattingLeavesTheSharedGmtimeBufferAlone) {
    const std::time_t held = 86400;  // 1970-01-02
    const std::tm* shared = std::gmtime(&held);
    ASSERT_NE(shared, nullptr);
    const std::tm before = *shared;

    EXPECT_EQ(db::encoding::timestampToString(std::time_t{1767323045}), "2026-01-02T03:04:05Z");
    EXPECT_EQ(db::encoding::getCurrentTimestamp().size(), 16u);
    EXPECT_EQ(db::encoding::getDate().size(), 8u);

    EXPECT_EQ(shared->tm_year, before.tm_year);
    EXPECT_EQ(shared->tm_yday, before.tm_yday);
    EXPECT_EQ(shared->tm_hour, before.tm_hour);
}

}
