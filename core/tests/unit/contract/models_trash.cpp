// Contract models: the trash against its declared shapes (see model_suites.hpp): ops::trash::toJson.

#include "model_suites.hpp"

#include "ops/Replace.hpp"
#include "ops/Trash.hpp"

namespace vh::test::contract_models {

void checkTrashModels(Checker& c) {
    namespace trash = ops::trash;
    const trash::Keep server{.seconds = 86400, .server_seconds = 86400, .least_seconds = 3600, .bucket_seconds = 86400};
    const trash::Keep own{.seconds = 1800, .setting = 1800, .server_seconds = 86400, .max_bytes = 1 << 30, .limit_bytes = 1 << 30,
                          .warning = "Only 30 minutes."};
    const trash::Keep copy{.seconds = 86400, .server_seconds = 86400, .managed_by = "Another server's."};
    c.check(trash::toJson(server), "TrashKeep", "the server's setting");
    c.check(trash::toJson(own), "TrashKeep", "the vault's own");
    c.check(trash::toJson(copy), "TrashKeep", "a linked server's vault");

    trash::Listing listing{.keep = server, .files = 4, .bytes = 4096, .here_bytes = 1040, .bucket_bytes = 3072, .next = 3, .currency = "USD",
                           .unpriced = "no catalog"};
    listing.items = {{.id = 9, .path = "/docs/a.txt", .name = "a.txt", .size_bytes = 1024, .trashed_at = 1795700000,
                      .trashed_by = "cooper", .cause = "deleted", .seconds_left = 80000, .name_in_use = true, .content = "here"},
                     {.id = 8, .path = "/b", .name = "b", .cause = "replaced", .seconds_left = 0, .earlier_content = true, .file = "/new/b",
                      .content = "bucket",
                      .bucket = "main", .cost = "0.01"},
                     {.id = 7, .path = "/c", .name = "c", .cause = "sync", .content = "archived", .bucket = "main",
                      .conditions = {"A read takes 12 hours."}},
                     {.id = 3, .path = "/d", .name = "d", .cause = "deleted", .content = "managed"}};
    c.check(trash::toJson(listing), "TrashListing", "a page");
    c.check(trash::toJson(trash::Listing{}), "TrashListing", "nothing in it");

    trash::RestoreReport restored{.restored = 2, .failed = 1, .left = {4, 5}};
    restored.files = {{.id = 9, .path = "/a", .restored_to = "/a (restored)"},
                      {.id = 7, .path = "/c", .restored_to = "/c", .in_place = true, .archived = "DEEP_ARCHIVE"},
                      {.id = 3, .path = "/d", .error = "gone"}};
    c.check(trash::toJson(restored), "TrashRestoreResult", "trash.restore");
    c.check(trash::toJson(trash::Check{.files = 3, .too_large = 1, .low_space = true, .text = "One is too large.", .seconds = 7200}),
            "TrashCheck", "trash.check");
    c.check(trash::toJson(trash::Check{.undo = false, .files = 1, .text = "No trash."}), "TrashCheck", "without a trash");
    trash::Server whole{.keep = "24h", .max_size = "5%", .low_space = "10%", .keep_seconds = 86400, .limit_bytes = 1 << 30, .files = 4,
                        .bytes = 4096, .here_bytes = 1040, .bucket_bytes = 3072};
    whole.disk = {.size_bytes = 1ULL << 40, .used_bytes = 1ULL << 39, .free_bytes = 1ULL << 39, .low_below_bytes = 1ULL << 36, .low = false};
    whole.vaults = {{.id = 5, .name = "photos", .files = 4, .bytes = 4096, .here_bytes = 1040, .bucket_bytes = 3072,
                     .keep_seconds = 86400, .own = true, .managed = false}};
    c.check(trash::toJson(whole), "TrashServer", "trash.server.get");
    c.check(trash::toJson(trash::Server{}), "TrashServer", "a disk that doesn't say");
    c.check(trash::toJson(trash::EmptyReport{.files = 2, .bytes = 10, .kept = 1}), "TrashEmptyResult", "trash.empty");

    c.check(ops::replace::toJson({.files = {{.name = "a.txt", .there = "file", .content_version = "\"g1-00\"", .size_bytes = 3,
                                   .stored_at = 1795700000, .modified_at = 1795600000, .may_replace = true, .comparable = true,
                                   .same = "earlier", .same_since = 1795500000, .older = true, .free_name = "a (2).txt"}}})["files"][0],
            "ReplaceCheck", "an earlier content");
    c.check(ops::replace::toJson({.files = {{.name = "b", .there = "folder", .refusal = "a folder has this name", .free_name = "b (2)"}}})["files"][0],
            "ReplaceCheck", "a folder");
    c.check(ops::replace::toJson({.files = {{.name = "c", .there = "nothing"}}})["files"][0], "ReplaceCheck", "a free name");
}

}
