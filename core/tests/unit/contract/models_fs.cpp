// Contract models: fs serializers against their declared shapes (see model_suites.hpp): FsEntry (a listing's
// entries, dispatched to the File / Directory / Symlink serializer), FsEntryBase (the Entry base serializer that
// `entry` of fs.dir.list / fs.metadata goes through), PreviewPlan and FsChange (fs.changes.list).

#include "model_suites.hpp"

#include "fs/model/Directory.hpp"
#include "fs/model/Entry.hpp"
#include "fs/model/File.hpp"
#include "fs/model/Symlink.hpp"
#include "ops/FsChanges.hpp"
#include "ops/FsLocal.hpp"

#include <memory>
#include <vector>

namespace vh::test_contract_models_fs {

using json = nlohmann::json;

// Every optional base member set (they are only sent when set).
void fillFsEntry(fs::model::Entry& e, const std::string& name, const std::string& path) {
    e.id = 42;
    e.name = name;
    e.path = path;
    e.fuse_path = "/mnt/vaulthalla/docs" + path;
    e.size_bytes = 1234;
    e.is_hidden = false;
    e.is_system = false;
    e.created_at = 1760000000;
    e.updated_at = 1760003600;
    e.parent_id = 7;
    e.vault_id = 3;
    e.created_by = 1;
    e.last_modified_by = 2;
    e.owner_uid = 1000;
    e.group_gid = 1000;
    e.inode = 99;
    e.mode = 0644;
}

}

namespace vh::test::contract_models {

void checkFsModels(Checker& c) {
    using test_contract_models_fs::fillFsEntry;

    auto file = std::make_shared<fs::model::File>();
    fillFsEntry(*file, "report.pdf", "/docs/report.pdf");
    file->mime_type = "application/pdf";

    auto step = std::make_shared<fs::model::File>();
    fillFsEntry(*step, "part.step", "/docs/part.step");  // a derived artifact kind (PreviewPlan.derived)

    auto bare = std::make_shared<fs::model::File>();  // no optional base member, no MIME type
    bare->id = 9;
    bare->name = "a.bin";
    bare->path = "/a.bin";

    auto dir = std::make_shared<fs::model::Directory>();
    fillFsEntry(*dir, "docs", "/docs");
    dir->file_count = 3;
    dir->subdirectory_count = 1;

    auto link = std::make_shared<fs::model::Symlink>();
    fillFsEntry(*link, "latest", "/docs/latest");
    link->target = "report.pdf";

    const std::vector<std::shared_ptr<fs::model::Entry>> listing{file, step, bare, dir, link};
    for (const auto& entry : json(listing)) c.check(entry, "FsEntry", "fs.dir.list files[] (" + entry.value("name", "") + ")");
    // A detached vault's file whose contents never arrived: fs.dir.list adds the flag to the entry it lists
    // (protocols/ws/handler/fs/Storage.cpp; MirrorLeaveDbTest proves which files get it).
    auto missing = json(listing).at(0);
    missing["contents_missing"] = true;
    c.check(missing, "FsEntry", "fs.dir.list files[] (contents missing)");

    // `entry` is the Entry base serializer whatever the entry's kind.
    c.check(json(static_cast<const fs::model::Entry&>(*dir)), "FsEntryBase", "fs.dir.list entry (directory)");
    c.check(json(static_cast<const fs::model::Entry&>(*file)), "FsEntryBase", "fs.metadata entry (file)");
    c.check(json(static_cast<const fs::model::Entry&>(*bare)), "FsEntryBase", "fs.metadata entry (bare file)");

    // An S3 vault's (ops::fs::local::Listing adds them; LocalSpaceTest.ListingsSayWhereAFileIs proves which).
    namespace local = ops::fs::local;
    using vault::local_space::Stay;
    using vault::local_space::Why;
    const local::KeepView view{.path = "/docs/report.pdf", .folder = false, .setting = local::Setting::Keep, .from = "/docs",
                               .below = {{.path = "/docs/raw", .setting = local::Setting::Vault}}, .files = {1, 1234},
                               .on_disk = {1, 1234}, .copies = {{.remote_id = 4, .name = "aws", .state = "current", .verified = true,
                                           .archive = "archived"},
                                          {.remote_id = 5, .name = "b2", .state = "pending"}}};
    const auto viewJson = local::toJson(view);
    c.check(viewJson, "FsKeepView", "fs.keep.show view");
    c.check(local::toJson(local::KeepView{.path = "/", .everything_stays = "strategy sync"}), "FsKeepView",
            "fs.keep.show view (everything stays)");
    for (const auto& copy : viewJson.at("remotes")) c.check(copy, "FsRemoteCopy", "fs.keep.show view.remotes[]");
    c.check(viewJson.at("on_disk"), "FsFileCount", "fs.keep.show view.on_disk");
    auto listed = json(listing).at(0);
    listed["on_disk"] = false;
    listed["kept"] = true;
    listed["local_setting"] = "bucket";
    listed["local_setting_own"] = true;
    listed["leaving"] = false;
    c.check(listed, "FsEntry", "fs.dir.list files[] (S3 vault)");
    json looked = static_cast<const fs::model::Entry&>(*file);
    looked["on_disk"] = false;
    looked["kept"] = true;
    looked["remotes"] = viewJson.at("remotes");
    looked["local_setting"] = "bucket";
    looked["local_setting_own"] = false;
    looked["leaving"] = true;
    c.check(looked, "FsEntryBase", "fs.metadata entry (S3 vault)");
    const local::KeepView away{.path = "/scans", .setting = local::Setting::BucketOnly, .from = "/scans",
                               .above = local::Setting::Keep, .above_from = "/",
                               .below = {{.path = "/scans/new", .setting = local::Setting::Keep}}, .files = {3, 30},
                               .on_disk = {2, 20}, .vault_keeps = local::Keeps::UnlessSet, .leaving = {2, 20},
                               .stays = {{.stay = Stay{Why::OpenedLately}, .count = {1, 10}, .files = {"/scans/a"}},
                                         {.stay = Stay{Why::Paused, "b2"}, .count = {1, 10}, .files = {}}},
                               .archived_ok = {{.at = 1760000000, .by = "ann"}}, .lost = {1, 10}, .lost_files = {"/scans/b"}};
    c.check(local::toJson(away), "FsKeepView", "fs.keep.show view (only in the bucket)");
    c.check(local::toJson(local::BucketOnlyReport{.view = away, .set = true, .files = {3, 30}, .here = {2, 20}, .goes = {1, 10},
                                                  .stays = away.stays, .archived = true, .archived_files = {1, 10},
                                                  .archived_conditions = {"12 to 48 hours"}}),
            "FsBucketOnlySet", "fs.bucket_only.set");
    c.check(local::toJson(local::BucketOnlyReport{}), "FsBucketOnlySet", "fs.bucket_only.set (nothing there)");
    c.check(local::toJson(local::KeepReport{.view = view, .set = true, .wanted = {2, 20},
                                            .sources = {{.bucket = "aws", .part = {2, 20}, .cost = "0.01"},
                                                        {.bucket = "b2", .part = {1, 1}, .cost = {}}},
                                            .currency = "USD", .unpriced = "no price", .free_space = 100, .archived = {1, 5},
                                            .archived_files = {"/docs/a"}, .fetched = {1, 10}, .failed = 1,
                                            .failures = {{.path = "/docs/b", .error = "no answer"}}, .stopped = "time", .left = {1, 10}}),
            "FsKeepSet", "fs.keep.set");
    c.check(local::toJson(local::KeepReport{}), "FsKeepSet", "fs.keep.set (nothing to download)");
    local::FreeReport freed{.files = {30, 300}, .here = {30, 300}, .goes = {2, 20}, .read_back = {1, 10},
                            .read_back_cost = "0.02", .currency = "USD", .archived_only = {1, 10},
                            .archived_conditions = {"12 to 48 hours"}, .freed = {1, 10}, .stopped = "time", .left = 1};
    for (auto why = static_cast<int>(Why::NotCache); why <= static_cast<int>(Why::Busy); ++why)
        freed.stays.push_back({.stay = Stay{static_cast<Why>(why), why % 2 ? "b2" : ""}, .count = {1, 10}, .files = {"/a"}});
    c.check(local::toJson(freed), "FsFree", "fs.free");
    local::Job run{.id = 1766400000001, .kind = local::Job::Kind::Keep, .path = "/docs", .by = "ann", .started_at = 1760000000,
                   .done = {1, 10}, .total = {2, 20}, .stopping = true};
    c.check(local::toJson(run), "FsLocalJob", "fs.local.job.get (running)");
    run.finished_at = 1760000060;
    run.error = "something failed";
    run.keep.emplace();
    run.free.emplace();
    c.check(local::toJson(run), "FsLocalJob", "fs.local.job.get (ended)");
    c.check(local::toJson(local::Status{.cannot = Stay{Why::Mirrored}, .files = {2, 20}, .on_disk = {1, 10}, .kept = {1, 10},
                                        .limit = 5, .checked = {{.bytes = 10, .at = 1760000000,
                                                                 .stays = {{"kept", {{"files", 1}, {"bytes", 10}}}}}}}),
            "FsLocalStatus", "fs.local.status");
    c.check(local::toJson(local::Status{}), "FsLocalStatus", "fs.local.status (no limit)");
    c.check(local::toJson(local::Status{.bucket_only_refused = "It has no bucket", .bucket_only = {2, 20}, .leaving = {1, 10},
                                        .last_run = vault::local_space::MoveOut{.at = 1760000000, .here = {1, 10}, .freed = {1, 10},
                                                                                .stays = {{Why::NotAgreed, {1, 10}}},
                                                                                .left = {1, 10}, .stopped = "time"},
                                        .lost = {1, 10}}),
            "FsLocalStatus", "fs.local.status (only in the bucket)");
    c.check(local::toJson(local::FreeReport{}), "FsFree", "fs.free (nothing there)");

    db::query::fs::Change created{.revision = 12, .kind = "create", .vault_id = 3, .entry_id = 42, .parent_id = 7,
                                  .entry_type = "file", .name = "report.pdf", .path = "/docs/report.pdf",
                                  .changed_at = 1760000000};
    c.check(ops::fs_changes::toJson(created), "FsChange", "fs.changes.list changes[] (create)");
    auto moved = created;
    moved.kind = "move";
    moved.old_parent_id = 1;
    moved.old_path = "/report.pdf";
    c.check(ops::fs_changes::toJson(moved), "FsChange", "fs.changes.list changes[] (move)");
    auto gone = created;
    gone.kind = "delete";
    gone.entry_type.reset();
    gone.parent_id.reset();
    c.check(ops::fs_changes::toJson(gone), "FsChange", "fs.changes.list changes[] (delete, unknown type)");
}

}
