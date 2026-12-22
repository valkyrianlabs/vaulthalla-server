#pragma once

#include "storage/PlaintextReader.hpp"

#include <optional>
#include <string>
#include <string_view>

// Objects a body GET refuses until the provider has restored them: the AWS S3 classes GLACIER and DEEP_ARCHIVE, and
// INTELLIGENT_TIERING objects AWS moved to one of its opt-in archive access tiers.
namespace vh::storage::s3::archive {

enum class State {
    Readable,   // not archived
    Archived,   // archived, and no restore is known to have been requested
    Restoring,  // a restore was requested and has not finished
    Restored    // a restore finished: readable until it expires
};

struct Status {
    State state{State::Readable};
    std::string storage_class;                  // upper case, as the provider names it; empty = its default
    std::optional<std::string> restored_until;  // the restored copy's expiry-date as sent (HTTP date)

    [[nodiscard]] bool blocksRead() const { return state == State::Archived || state == State::Restoring; }
    [[nodiscard]] bool operator==(const Status&) const = default;
};

// GLACIER or DEEP_ARCHIVE (any letter case).
[[nodiscard]] bool isArchiveClass(std::string_view storageClass);
[[nodiscard]] bool isArchiveClass(const std::optional<std::string>& storageClass);

// From a HEAD's x-amz-storage-class, x-amz-restore and x-amz-archive-status (Intelligent-Tiering only).
[[nodiscard]] Status fromHeaders(const std::optional<std::string>& storageClass,
                                 const std::optional<std::string>& restore,
                                 const std::optional<std::string>& archiveStatus);

// From an index row: its storage_class and restore_status, which holds an x-amz-restore value (written when a restore
// is requested or its state is read), a listing's <RestoreStatus> element, or an inventory's Intelligent-Tiering
// access tier. Only as fresh as the row: Restoring and Restored need a HEAD before they are believed.
[[nodiscard]] Status fromIndex(const std::optional<std::string>& storageClass,
                               const std::optional<std::string>& restoreStatus);

// The restore_status an index row keeps for a state (fromIndex reads it back); nullopt when there is none to keep.
[[nodiscard]] std::optional<std::string> indexValue(const Status& status);

// What a reader throws for a blocked object: "archived in GLACIER: request a restore first (vh fs restore): <what>".
// Without a status (the provider refused a GET, which doesn't say whether a restore is under way) it names both.
[[nodiscard]] ContentArchived blocked(const Status& status, const std::string& what);
[[nodiscard]] ContentArchived refused(const std::string& storageClass, const std::string& what);

// The storage class of an error answer that means "archived" (403 InvalidObjectState for a GET, 403
// ObjectNotInActiveTierError for a copy), or nullopt for any other answer. "" when the body doesn't name the class.
[[nodiscard]] std::optional<std::string> archivedClassOf(long httpStatus, const std::string& errorBody);

}
