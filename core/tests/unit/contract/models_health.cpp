// Contract models: health findings against their declared shapes (see model_suites.hpp): vh::health::to_json for the
// remedy, the mark, the finding, the class and the snapshot (HealthFindings, with ops::health::list's additions).

#include "model_suites.hpp"

#include "health/Catalog.hpp"
#include "health/Findings.hpp"
#include "ops/Fixes.hpp"
#include "ops/Health.hpp"

namespace vh::test::contract_models {

using json = nlohmann::json;

void checkHealthModels(Checker& c) {
    const health::Remedy open{.id = "open", .label = "Open storage", .kind = "open", .href = "/health/storage"};
    const health::Remedy command{.id = "sync",
                                 .label = "Sync now",
                                 .kind = "command",
                                 .command = "storage.vault.sync",
                                 .payload = json{{"id", 3}},
                                 .effect = "write"};
    c.check(json(open), "HealthRemedy", "a place to open");
    c.check(json(command), "HealthRemedy", "a command to run");

    const health::Mark silenced{.cls = "system.retention.warning",
                                .subject = "",
                                .state = "silenced",
                                .severity = "warning",
                                .setBy = 7,
                                .setByName = "admin",
                                .setAt = 1795700000,
                                .expiresAt = 1795786400,
                                .note = "Cleanup runs on Sunday."};
    const health::Mark acknowledged{.cls = "system.fuse.error_rate_high",
                                    .subject = "",
                                    .state = "acknowledged",
                                    .severity = "error",
                                    .setByName = "gone"};
    c.check(json(silenced), "HealthFindingMark", "a silence with an expiry and a note");
    c.check(json(acknowledged), "HealthFindingMark", "an acknowledgement by an account that is gone");

    const health::Active raised{.code = "system.fuse.error_rate_high",
                                .subject = "",
                                .cardId = "system.fuse",
                                .severity = "error",
                                .title = "FUSE Filesystem",
                                .message = "FUSE alertable error rate is above 10%.",
                                .href = "/health/filesystem#fuse",
                                .metricKey = "alertable_error_rate",
                                .why = {.evidence = {{.rule = "fuse.error_rate", .label = "Failed filesystem operations",
                                                      .metricKey = "alertable_error_rate", .value = 0.12, .unit = "ratio",
                                                      .comparison = "gt", .threshold = 0.1, .windowSeconds = 3600,
                                                      .observedAt = 1795700000},
                                                     health::unmeasured("fuse.checked", "Checked")},
                                        .subjects = {{.kind = "errno", .id = "EIO", .name = "Input/output error", .reason = "disk",
                                                      .detail = "12 in the last hour", .at = 1795700000},
                                                     {.kind = "operation", .id = "operation", .name = "copy", .recordId = "812",
                                                      .failure = diag::failure({.code = diag::Code::DiskFull}, diag::Stage::Transfer, "")},
                                                     health::vaultSubject(9)}}};
    for (const auto& e : raised.why.evidence) c.check(json(e), "HealthEvidence", e.rule);
    for (const auto& s : raised.why.subjects) c.check(json(s), "HealthSubject", s.kind);
    const health::Finding active{.raised = raised, .openedAt = 1795600000, .opened7d = 3};
    const health::Finding marked{.raised = raised, .state = "acknowledged", .mark = acknowledged};
    health::Active unknown = raised;
    unknown.code = "system.not_in_the_catalog";
    unknown.href = std::nullopt;
    unknown.metricKey = std::nullopt;
    c.check(json(active), "HealthFinding", "an active finding");
    c.check(json(marked), "HealthFinding", "an acknowledged finding");
    diag::guess::Answer likely{.causes = {{.id = "api_key_changed", .words = "The API key was changed.", .confidence = diag::guess::Confidence::Likely,
                                           .evidence = {{.id = "first_failure", .label = "First failure", .at = 1795600000},
                                                        {.id = "failure", .label = "Failed with", .value = "s3.access_denied"}},
                                           .look = open}},
                               .missing = {"config_changed"}};
    c.check(json(health::Finding{.raised = raised, .likely = likely}), "HealthFinding", "a finding with a likely cause");
    c.check(json(health::Finding{.raised = raised, .likely = diag::guess::Answer{.note = std::string(diag::guess::kTooLittle)}}), "HealthFinding",
            "a finding with too little to go on");
    c.check(json(likely), "HealthLikely", "likely causes");
    c.check(json(likely.causes[0]), "HealthLikelyCause", "one");
    c.check(json(likely.causes[0].evidence[0]), "HealthLikelyFact", "a time");
    c.check(json(health::Finding{.raised = unknown}), "HealthFinding", "a finding of a class the catalog lacks");

    diag::rules::Fix fix{.rule = diag::rules::find("use_region"), .id = 4, .remote = {.vault_id = 3, .id = 2}, .vault_name = "photos",
                         .remote_name = "b2", .finding = "system.storage.sync_failing", .run_id = 812, .value = "eu-west-1", .can_apply = true};
    c.check(json(fix), "HealthFix", "an offer");
    fix.state = diag::rules::Fix::State::NotHelped;
    fix.by = "anna";
    fix.at = 1795700000;
    fix.note = "the key was refused";
    fix.after = diag::failure({.code = diag::Code::S3AccessDenied}, diag::Stage::Upload, "");
    c.check(json(fix), "HealthFix", "one that did not help");
    c.check(json(diag::failure({.code = diag::Code::S3WrongRegion, .upstream = diag::upstream(400, "PermanentRedirect", "R1", "eu-west-1")},
                               diag::Stage::Upload, "PUT failed (HTTP 400)")), "Failure", "one whose provider named a region");
    c.check(ops::fixes::ruleJson(*diag::rules::find("outage_cleared"), {}, 3, 2, 1795700000), "FixRule", "a rule that was applied");
    c.check(ops::fixes::ruleJson(*diag::rules::find("use_region"), {}, 0, 0, 0), "FixRule", "one that never was");
    c.check(json(health::Finding{.raised = raised, .fixes = {fix}}), "HealthFinding", "a finding with what was tried");

    c.check(json(health::Remedy{.id = "log", .label = "Read the log", .kind = "shell", .shell = "vh status"}), "HealthRemedy",
            "a line for a terminal");
    c.check(json(health::findClass("system.db.warning")->explanation), "HealthExplanation", "a class's explanation");
    for (const auto& cls : health::catalog()) c.check(json(cls), "HealthFindingClass", cls.code);

    c.check(json(ops::health::TimelineEvent{.kind = "finding_severity_changed", .at = 1795700000, .message = "12% failed",
                                            .severity = "error", .previousSeverity = "warning", .cls = "system.fuse.error_rate_high",
                                            .subject = "", .title = "Filesystem errors are high", .openedAt = 1795600000, .why = raised.why}),
            "HealthEvent", "a finding that got worse");
    c.check(json(ops::health::TimelineEvent{.kind = "version_changed", .at = 1795700000, .message = "started", .version = "1.46.0",
                                            .previousVersion = "1.45.0"}), "HealthEvent", "an upgrade");
    c.check(json(ops::health::TimelineEvent{.kind = "sync_failed", .at = 1795700000, .message = "failed", .severity = "error",
                                            .vaultId = 3, .vaultName = "photos", .error = "AccessDenied", .runId = 812}), "HealthEvent", "a sync");
    c.check(json(ops::health::TimelineEvent{.kind = "config_changed", .at = 1795700000, .message = "changed",
                                            .action = "trash.server.set", .actor = "admin"}), "HealthEvent", "a setting");

    health::Snapshot snapshot{.overallStatus = "error",
                              .errorCount = 1,
                              .warningCount = 0,
                              .unattendedErrorCount = 0,
                              .unattendedWarningCount = 0,
                              .checkedAt = 1795700000,
                              .findings = {marked},
                              .silences = {silenced}};
    json answer = snapshot;
    answer["can_manage"] = true;
    c.check(answer, "HealthFindings", "health.findings.list");
    answer["catalog"] = health::catalog();
    c.check(answer, "HealthFindings", "health.findings.list with the catalog");
    json empty = health::Snapshot{.overallStatus = "healthy"};
    empty["can_manage"] = false;
    c.check(empty, "HealthFindings", "nothing to report");
}

}
