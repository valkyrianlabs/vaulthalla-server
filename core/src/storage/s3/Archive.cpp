#include "storage/s3/Archive.hpp"

#include <fmt/format.h>
#include <pugixml.hpp>

#include <algorithm>
#include <cctype>

namespace vh::storage::s3::archive {
namespace archive_detail {

std::string upper(std::string s) {
    std::ranges::transform(s, s.begin(), [](const unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return s;
}

// Upper case letters and digits only: "Archive Access", "ARCHIVE_ACCESS" and "ArchiveAccess" read alike.
std::string squeezed(const std::string& s) {
    std::string out;
    for (const unsigned char c : s)
        if (std::isalnum(c)) out += static_cast<char>(std::toupper(c));
    return out;
}

bool has(const std::string& haystack, const std::string_view needle) { return haystack.find(needle) != std::string::npos; }

std::optional<std::string> expiryOf(const std::string& restore) {
    constexpr std::string_view kName = "expiry-date=\"";
    const auto at = restore.find(kName);
    if (at == std::string::npos) return std::nullopt;
    const auto from = at + kName.size();
    const auto to = restore.find('"', from);
    if (to == std::string::npos || to == from) return std::nullopt;
    return restore.substr(from, to - from);
}

constexpr std::string_view kIntelligentTiering = "INTELLIGENT_TIERING";

std::string classOrArchive(const std::string& storageClass) {
    return storageClass.empty() ? "an archive storage class" : storageClass;
}

}

bool isArchiveClass(const std::string_view storageClass) {
    const auto upper = archive_detail::upper(std::string(storageClass));
    return upper == "GLACIER" || upper == "DEEP_ARCHIVE";
}

bool isArchiveClass(const std::optional<std::string>& storageClass) {
    return storageClass && isArchiveClass(std::string_view(*storageClass));
}

Status fromHeaders(const std::optional<std::string>& storageClass, const std::optional<std::string>& restore,
                   const std::optional<std::string>& archiveStatus) {
    Status out;
    if (storageClass) out.storage_class = archive_detail::upper(*storageClass);
    const auto asked = restore ? archive_detail::squeezed(*restore) : std::string{};
    const bool ongoing = archive_detail::has(asked, "ONGOINGREQUESTTRUE");
    if (isArchiveClass(std::string_view(out.storage_class))) {
        if (ongoing) out.state = State::Restoring;
        else if (archive_detail::has(asked, "ONGOINGREQUESTFALSE")) {
            out.state = State::Restored;
            out.restored_until = archive_detail::expiryOf(*restore);
        } else out.state = State::Archived;
    } else if (archiveStatus && !archiveStatus->empty()) {
        // AWS drops x-amz-archive-status once the object is back in the Frequent Access tier.
        if (out.storage_class.empty()) out.storage_class = archive_detail::kIntelligentTiering;
        out.state = ongoing ? State::Restoring : State::Archived;
    }
    return out;
}

Status fromIndex(const std::optional<std::string>& storageClass, const std::optional<std::string>& restoreStatus) {
    Status out;
    if (storageClass) out.storage_class = archive_detail::upper(*storageClass);
    const bool archiveClass = isArchiveClass(std::string_view(out.storage_class));
    const bool tiering = out.storage_class == archive_detail::kIntelligentTiering;
    if (!archiveClass && !tiering) return out;

    if (!restoreStatus || restoreStatus->empty()) {
        out.state = archiveClass ? State::Archived : State::Readable;
        return out;
    }
    const auto text = archive_detail::squeezed(*restoreStatus);
    if (archive_detail::has(text, "ONGOINGREQUESTTRUE") || archive_detail::has(text, "ISRESTOREINPROGRESSTRUE")) {
        out.state = State::Restoring;
    } else if (archive_detail::has(text, "ONGOINGREQUESTFALSE") ||
               archive_detail::has(text, "ISRESTOREINPROGRESSFALSE")) {
        out.state = State::Restored;
        out.restored_until = archive_detail::expiryOf(*restoreStatus);
    } else {
        // An inventory's access tier: Archive Instant Access and the other instant tiers are read like any object.
        const bool instant = text.ends_with("FREQUENT") || text.ends_with("FREQUENTACCESS") ||
                             text.ends_with("INSTANT") || text.ends_with("INSTANTACCESS");
        out.state = tiering && instant ? State::Readable : State::Archived;
    }
    return out;
}

std::optional<std::string> indexValue(const Status& status) {
    switch (status.state) {
    case State::Restoring: return "ongoing-request=\"true\"";
    case State::Restored:
        return status.restored_until ? "ongoing-request=\"false\", expiry-date=\"" + *status.restored_until + "\""
                                     : std::string("ongoing-request=\"false\"");
    case State::Archived:
        // The class alone says it for GLACIER and DEEP_ARCHIVE; an Intelligent-Tiering row has to remember it.
        if (status.storage_class == archive_detail::kIntelligentTiering) return "IntelligentTieringAccessTier=ARCHIVE";
        break;
    case State::Readable: break;
    }
    return std::nullopt;
}

ContentArchived blocked(const Status& status, const std::string& what) {
    const auto where = archive_detail::classOrArchive(status.storage_class);
    if (status.state == State::Restoring)
        return {status.storage_class, true,
                fmt::format("archived in {}: its restore has not finished yet, try again later: {}", where, what)};
    return {status.storage_class, false,
            fmt::format("archived in {}: request a restore first (vh fs restore): {}", where, what)};
}

ContentArchived refused(const std::string& storageClass, const std::string& what) {
    return {storageClass, false,
            fmt::format("archived in {}: request a restore first (vh fs restore), or wait for the one already "
                        "requested: {}", archive_detail::classOrArchive(storageClass), what)};
}

std::optional<std::string> archivedClassOf(const long httpStatus, const std::string& errorBody) {
    if (httpStatus != 403) return std::nullopt;
    pugi::xml_document doc;
    if (!doc.load_string(errorBody.c_str())) return std::nullopt;
    const auto error = doc.child("Error");
    const std::string_view code = error.child_value("Code");
    if (code != "InvalidObjectState" && code != "ObjectNotInActiveTierError") return std::nullopt;
    return archive_detail::upper(error.child_value("StorageClass"));
}

}
