// Contract models: sync conflict serializers against their declared shapes (see model_suites.hpp):
// ops::conflicts::to_json for ConflictView, Summary and ResolveResult; ops::sync_status::passJson and toJson.

#include "model_suites.hpp"

#include "ops/Hybrid.hpp"
#include "ops/BucketRule.hpp"
#include "ops/Conflicts.hpp"
#include "ops/Outside.hpp"
#include "ops/SyncStatus.hpp"
#include "sync/Progress.hpp"

#include <chrono>
#include <memory>

namespace vh::test_contract_models_sync {

ops::conflicts::ConflictView syncConflictView() {
    ops::conflicts::ConflictView v;
    auto& r = v.record;
    r.id = 11;
    r.vault_id = 3;
    r.file_id = 44;
    r.path = "/cad/part.step";
    r.name = "part.step";
    r.created_at = 1760000000;
    r.updated_at = 1760000600;
    r.reasons = {{.code = "both_changed", .message = "Both copies changed since the last sync"}};
    r.local = {.size_bytes = 10, .mime_type = "model/step", .content_hash = "abc", .modified_at = 1760000000,
               .etag = {}, .encrypted = {}, .encryption_iv = {}, .key_version = {}};
    r.remote = {.size_bytes = 12, .mime_type = "model/step", .content_hash = "def", .modified_at = 1760000300,
                .etag = "\"etag\"", .encrypted = true, .encryption_iv = {}, .key_version = {}};
    v.vault_name = "cad";
    v.can_overwrite = true;
    v.preview = preview::contract::classify("part.step", std::string("model/step"));
    return v;
}

// A round with a file in every state, and the one before it.
struct SyncPasses {
    nlohmann::json running, last, blind;

    SyncPasses() {
        using namespace sync::progress;
        using std::chrono::seconds;
        Clock::time_point steady{};
        const auto registry = std::make_shared<Registry>([&] { return Registry::Now{steady, 1760000000}; });
        constexpr RemoteRef remote{.vault_id = 3, .id = 1};
        constexpr uint64_t gb = 1'000'000'000;
        const auto start = [&](const uint64_t removals) {
            const auto pass = registry->begin({.remote = remote, .run_uuid = "9b2d", .trigger = "schedule"});
            pass.plan({{.file_id = 1, .path = "/a", .bytes = gb}, {.file_id = 2, .path = "/b", .bytes = gb},
                       {.file_id = 3, .path = "/c", .bytes = gb, .relayed = true}, {.file_id = 4, .path = "/d", .bytes = 90 * gb},
                       {.file_id = 5, .path = "/e", .bytes = gb},
                       {.file_id = 0, .path = "/f", .bytes = gb, .direction = Direction::Down}},
                      removals, 4);
            return pass;
        };
        {
            const auto pass = start(0);
            pass.transfer(1).start();
            pass.transfer(1).failed("the connection was lost");
            pass.finish("error", "1 async sync operation(s) failed",
                        vh::diag::failure({.code = vh::diag::Code::S3AccessDenied}, vh::diag::Stage::Upload, "1 async sync operation(s) failed"));
        }
        last = ops::sync_status::passJson(*registry->read(remote).last, {true}, true);

        const auto pass = start(2);
        pass.removed();
        for (std::size_t i = 0; i < 4; ++i) pass.transfer(i).start();
        for (int s = 1; s <= 20; ++s) {
            steady += seconds(1);
            for (const std::size_t i : {0U, 1U, 3U}) pass.transfer(i).sent(static_cast<uint64_t>(s) * 9'000'000);
            pass.transfer(2).received(static_cast<uint64_t>(s) * 9'000'000);
        }
        pass.transfer(0).done();
        pass.transfer(1).retrying({.part = 2, .parts = 16, .attempt = 1, .attempts = 6, .pause = seconds(2),
                                   .connection = true});
        const auto read = *registry->read(remote).running;
        running = ops::sync_status::passJson(read, std::vector<bool>(6, true), true);
        blind = ops::sync_status::passJson(read, std::vector<bool>(6, false), false);
    }
};

ops::sync_status::RemoteHead syncRemoteHead() {
    return {.remote_id = 1, .name = "aws", .provider = "AWS", .storage_tier = "DEEP_ARCHIVE", .bucket = "films", .state = "active", .access = "full"};
}

}

namespace vh::test::contract_models {

void checkSyncModels(Checker& c) {
    using json = nlohmann::json;

    c.check(json(test_contract_models_sync::syncConflictView()), "SyncConflict", "sync.conflicts.list conflicts[]");
    ops::conflicts::ConflictView unknown;  // no times, no side metadata
    c.check(json(unknown), "SyncConflict", "sync.conflicts.list conflicts[] (sparse)");

    ops::conflicts::Summary summary{.total = 3, .vaults = {{.vault_id = 3, .vault_name = "cad", .count = 3}}};
    c.check(json(summary), "SyncConflictSummary", "sync.conflicts.summary");
    c.check(json(ops::conflicts::Summary{}), "SyncConflictSummary", "sync.conflicts.summary (none)");

    ops::conflicts::ResolveResult result{
        .decision = ops::conflicts::Decision::KeepRemote,
        .results = {{.conflict_id = 11, .ok = true, .status = "resolved", .message = std::nullopt},
                    {.conflict_id = 12, .ok = false, .status = "denied", .message = "you need Overwrite on /x"}},
        .resolved = 1,
        .failed = 1};
    c.check(json(result), "SyncConflictResolveResult", "sync.conflicts.resolve");

    namespace st = ops::sync_status;
    const test_contract_models_sync::SyncPasses passes;
    const auto remote = test_contract_models_sync::syncRemoteHead();
    const st::VaultHead vault{.vault_id = 3, .vault_name = "films", .whole_vault = true, .names_hidden = false};
    c.check(st::toJson(vault, std::vector<st::RemoteProgress>{
                                  {.remote = remote, .running = passes.running, .last = passes.last,
                                   .next = {.state = "after_running", .due_at = {}, .after_seconds = 600}},
                                  {.remote = {.remote_id = 2, .name = "b2", .provider = {}, .storage_tier = {}, .bucket = {}, .state = "paused",
                                              .access = "none"},
                                   .running = passes.blind, .last = nullptr,
                                   .next = {.state = "scheduled", .due_at = 1760000300, .after_seconds = {}}}}),
            "SyncVaultProgress", "sync.progress.get vaults[]");
    c.check(passes.running, "SyncPass", "running");
    c.check(passes.last, "SyncPass", "last");
    c.check(passes.running.at("time_left"), "SyncTimeLeft", "time left");
    c.check(passes.running.at("active").at(0), "SyncFile", "a moving file");
    c.check(passes.last.at("failures").at(0), "SyncFile", "a failed file");
    c.check(passes.running.at("active").at(1), "SyncFile", "a relayed file");
    c.check(passes.running.at("total"), "SyncTally", "total");
    const st::RemoteParity parity{.remote = remote, .all = {.files = 9, .bytes = 90}, .held = {.files = 6, .bytes = 60},
                                  .listed = {.files = 3, .bytes = 30}, .checksum = {.files = 2, .bytes = 20},
                                  .records = {.files = 1, .bytes = 10}, .missing = {{"waiting", {.files = 3, .bytes = 30}}},
                                  .listed_at = 1760000000, .last_success_at = 1760000100, .surveyed_at = 1760000200,
                                  .bucket_changes = db::query::sync::Event::BucketChanges{
                                      .days = 30, .put_back = 2, .followed = 1, .last_at = 1760000050, .held = 0}};
    c.check(st::toJson(vault, std::vector{parity}), "SyncVaultParity", "sync.parity.get");
    c.check(st::toJson(vault, std::vector{parity}).at("remotes").at(0), "SyncRemoteParity", "sync.parity.get remotes[]");
    c.check(st::toJson(vault, std::vector<st::RemoteProgress>{{.remote = remote, .running = nullptr, .last = nullptr, .next = {}}})
                .at("remotes").at(0), "SyncRemoteProgress", "an idle bucket");
    c.check(st::toJson(st::MissingPage{.vault_id = 3, .remote_id = 1, .names_hidden = false, .offset = 0, .total = 1,
                                       .files = {{.file_id = 4, .path = "/d", .bytes = 90, .bytes_done = 10,
                                                  .reason = "failed", .error = "the connection was lost"}}}),
            "SyncMissingPage", "sync.parity.missing");

    namespace br = ops::bucket_rule;
    using Rule = db::query::sync::BucketRule;
    c.check(br::toJson(br::Status{.vault_id = 3, .vault_name = "films", .bucket = "films-bucket", .readable = true,
                                  .conflict_policy = "auto",
                                  .state = {.listed_at = 1760000000, .stopped_at = 1760000100,
                                            .unsent = Rule::Bucket::Unsent{.files = 2, .bytes = 30, .at = 1760000000},
                                            .joined_at = 1760000000},
                                  .list_every_seconds = 3600,
                                  .not_taken = {.total = 1, .bytes = 10,
                                                .first = {{.key = "/cold.bin", .why = "archived", .bytes = 10, .since = 1760000000}}},
                                  .changes = {.days = 30, .put_back = 2, .followed = 1, .last_at = 1760000050, .held = 1},
                                  .conflicts = 1, .to_send = {.files = 7, .bytes = 90}, .lost = {.files = 1, .bytes = 12},
                                  .lost_first = {{"/only-there.bin", 12}}, .names_hidden = false}),
            "SyncBucketStatus", "sync.bucket.get");
    c.check(br::toJson(br::Status{}), "SyncBucketStatus", "sync.bucket.resend");

    namespace out = ops::outside;
    c.check(out::toJson(out::Event{.id = 5, .vault_id = 3, .vault_name = "films", .remote_id = 2, .remote_name = "main",
                                   .provider = "AWS", .bucket = "films-bucket", .started_at = 1760000000, .last_at = 1760000100,
                                   .files = 3, .changed = 1, .deleted = 1, .both = 1, .kept_files = 2, .kept_bytes = 90, .not_here = 1,
                                   .share = 1.5, .ends_at = 1760086500, .limit_bytes = 1000, .can_hold = true, .may_decide = true,
                                   .free_bytes = 5000, .trash_room_bytes = 40}),
            "OutsideEvent", "sync.outside.list");
    c.check(out::toJson(out::Event{}), "OutsideEvent", "sync.outside.list (nothing known)");
    c.check(out::toJson(out::Files{.total = 2, .offset = 0,
                                   .files = {{.id = 7, .path = "/a.txt", .what = "both", .now = "server",
                                              .mine = out::File::Version{.bytes = 5, .modified_at = 1760000000},
                                              .theirs = out::File::Version{.bytes = 6, .modified_at = 1760000001}, .state = "kept",
                                              .in_between = 1},
                                             {.id = 8, .path = "/b.txt", .what = "deleted", .now = "bucket", .state = "not_here"}}}),
            "OutsideFiles", "sync.outside.files");
    c.check(out::toJson(out::Report{.files = 2, .back = 1, .no_version = 1, .failed = 1, .errors = {{.path = "/c", .error = "denied"}},
                                    .left = 4}), "OutsideResult", "sync.outside.decide");

    namespace hy = ops::hybrid;
    c.check(hy::toJson(hy::Review{.vault_id = 3, .vault_name = "films", .from = "cache",
                                  .entries = {{.id = 4, .path = "/films", .folder = true, .files = {3, 30}, .here = {1, 10},
                                               .archived = {1, 10}, .cloud = true, .archives = true, .fetch_cost = "0.30"},
                                              {.id = 5, .path = "/a.txt", .folder = false}},
                                  .hidden = 1, .settings = {{.path = "/films/raw", .keep = true}}, .limit = 5,
                                  .asks = true, .archived_conditions = {"12 to 48 hours"},
                                  .currency = "USD", .unpriced = "no price", .plan = "3f9a02c1d4e7"}),
            "SyncHybridReview", "sync.hybrid.review");
    c.check(hy::toJson(hy::Review{.from = "sync", .refused = "it has conflicts", .refused_code = "hybrid_conflicts"}),
            "SyncHybridReview", "sync.hybrid.review (refused)");
}

}
