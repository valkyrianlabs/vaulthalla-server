#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Reading vaulthalla.log back (Registry's FILE_LOG_FORMAT), for `vh diag logs`. Not the audit trail's file.
namespace vh::log {

struct Entry {
    std::uint64_t at{};       // epoch seconds
    std::string level{};      // "warning"
    std::string logger{};     // "sync"
    std::string text{};       // with the lines that follow without a head of their own
};

// What `text` has, oldest first. Lines before the first head belong to an entry that is cut off, and are left out.
[[nodiscard]] std::vector<Entry> entriesOf(std::string_view text);

// The last `most` bytes of the log: of the file in use and, where that is shorter, the one before it.
[[nodiscard]] std::string tailOf(const std::filesystem::path& dir, std::size_t most);

}
