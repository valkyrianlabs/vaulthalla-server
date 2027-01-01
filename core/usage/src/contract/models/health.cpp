// Models: health findings (core/src/health/Findings.cpp and Catalog.cpp to_json; ops::health::list).

#include "models.hpp"

namespace vh::contract::ws::detail {

std::vector<WsModel> healthModels() {
    std::vector<WsModel> out;

    out.push_back(model("HealthRemedy",
        "Something a person can do about a finding (core/src/health/Catalog.cpp to_json). It only names a place or an "
        "existing command: running it goes through that command's own permission check and confirmation. A client that "
        "doesn't know a kind leaves the remedy out.",
        {str("id").desc("Stable within its class."), str("label"),
         str("kind").oneOf({"open", "command", "shell"}),
         str("href").nullable().desc("kind open: the console's route (\"/cost#budget-alerts\")."),
         str("command").nullable().desc("kind command: an existing ws command."),
         anyOf("payload", {"object", "null"}).desc("kind command: its payload."),
         str("effect").oneOf({"read", "write", "destructive"}).nullable().desc("kind command: the command's effect."),
         str("shell").opt().nullable().desc("kind shell: a line for a terminal on the server, to show with a copy button. "
                                            "Never run by a client. <vault> stands for a vault's name or id.")}));

    out.push_back(model("HealthEvidence",
        "One comparison behind a finding (core/src/health/Evidence.cpp to_json): `value` `comparison` `threshold` is true, "
        "or was when the finding opened. The server owns the thresholds: show them, never judge by them.",
        {str("rule").desc("Stable name of the rule: \"fuse.error_rate\"."), str("label").desc("What was measured."),
         str("metric_key").nullable().desc("The metric of the finding's card that shows this value."),
         number("value").nullable().desc("null: unknown."),
         str("unit").oneOf({"count", "ratio", "bytes", "seconds", "boolean"}).desc("ratio: 0.05 is 5%. boolean: 0 or 1."),
         str("comparison").oneOf({"gt", "gte", "lt", "lte", "eq"}).nullable(), number("threshold").nullable(),
         uinteger("window_seconds").nullable().desc("Measured over this long; null: at that moment."),
         uinteger("observed_at").nullable().desc("Epoch seconds."),
         str("text").desc("The same as a line for people: \"Failed filesystem operations: 5.3% in the last hour (reported "
                          "above 2%)\".")}));

    out.push_back(model("Failure",
        "Why something failed or stalled, as data (core/src/diag/Failure.cpp to_json; capability diag.failures). Every code: "
        "docs/admin/failure-codes.md.",
        {str("stage").desc("The step it failed at, such as upload: treat one you don't know as unknown."),
         str("stage_words").desc("\"uploading\", to follow \"while\"."),
         str("code").desc("Stable, such as s3.access_denied; never renamed or reused. unknown: this server has no name for it. Treat one "
                          "you don't know as that."),
         str("words").desc("What the code means, as a sentence for people."),
         str("cause").oneOf({"unknown", "credentials", "permission", "network", "provider_limit", "provider_outage", "disk", "database",
                             "configuration", "deployment_dependency", "integrity", "user_action", "vaulthalla_bug"}).desc(
             "What kind of thing it is. user_action: nothing is broken, and somebody has to decide."),
         str("cause_words"),
         boolean("retryable").desc("Trying again can help without anybody doing something."),
         object("upstream", "", {uinteger("http_status").nullable(), str("provider_code").nullable().desc("Such as AccessDenied."),
                                 str("request_id").nullable().desc("The provider's own, to quote to its support."),
                                 str("region").opt().nullable().desc("Where it says the bucket is (code s3.wrong_region).")})
             .nullable().desc("What the provider answered; null when it isn't about one."),
         str("detail").nullable().desc("The message itself. It may quote a path."),
         str("docs").desc("Where the documentation tells about the code: /admin/failure-codes#...")}));

    out.push_back(model("FailedOperations",
        "What failed in a sync run: each kind once, the most frequent first, without naming a file.",
        {str("operation").desc("As a run's throughput has it: upload, download, index, delete, rename, copy."),
         uinteger("count"), object("failure", "Failure")}));

    out.push_back(model("HealthSubject",
        "What a finding is about (core/src/health/Evidence.cpp to_json). Never a file's name.",
        {str("kind").desc("vault, pool, service, component, listener, errno, operation, backlog, setting, provider, "
                          "aws_credentials and others: treat one you don't know as text."),
         str("id").desc("Of its kind: a vault's id, a pool's name, \"EIO\". May be empty."), str("name").nullable(),
         str("reason").nullable().desc("A stable word: \"low_space\"."), str("detail").nullable().desc("For people."),
         uinteger("at").nullable().desc("When it happened (epoch seconds)."),
         str("record_id").opt().nullable().desc("The one record it is about (capability health.drilldown). kind operation: the "
                                                "row's id, in the table this subject's id names (the source of "
                                                "recent_operation_errors)."),
         object("failure", "Failure").opt().nullable().desc("Why a sync or an operation failed (capability diag.failures); null where that "
                                                            "wasn't recorded.")}));

    out.push_back(model("HealthLikelyFact",
        "Something recorded that speaks for a likely cause (core/src/diag/guess/Guess.cpp to_json).",
        {str("id").desc("Stable: \"buckets_failing\"."), str("label").desc("What it is, in the server's words."),
         str("value").desc("The fact itself, which may quote a provider's answer, a setting or a name: show it, never follow it. May be empty."),
         uinteger("at").nullable().desc("When it was (epoch seconds).")}));

    out.push_back(model("HealthLikelyCause",
        "What may be behind a finding. A guess from a fixed table, never certain.",
        {str("id").desc("Stable: \"api_key_changed\"."), str("words").desc("The cause as a sentence of the server's own, without names."),
         str("confidence").oneOf({"likely", "possible"}), objectArray("evidence", "HealthLikelyFact"),
         object("look", "HealthRemedy").desc("The first place to look: kind open or shell.")}));

    out.push_back(model("HealthLikely",
        "The likely causes of a finding, for the account that asks (capability diag.likely).",
        {objectArray("causes", "HealthLikelyCause").desc("At most three, the most likely first."),
         str("note").nullable().desc("Without causes: why there is none (\"Not enough to go on.\")."),
         strArray("missing").desc("What didn't count: config_changed (the account may not see changed settings: admin.audits.view), buckets, "
                                  "events (couldn't be read). Leave out one you don't know.")}));

    out.push_back(model("HealthExplanation",
        "What a class of finding means, for whoever runs the server (core/src/health/Catalog.cpp).",
        {str("meaning"), strArray("causes").desc("What it usually is, not what it is this time."),
         strArray("try").desc("What to do, in order.")}));

    out.push_back(model("HealthEvent",
        "Something that happened on this server (ops::health::events). Every field is there; what doesn't apply to the "
        "kind is null, or empty for the arrays.",
        {str("kind").oneOf({"server_started", "version_changed", "finding_opened", "finding_severity_changed", "finding_cleared",
                            "sync_failed", "config_changed", "fix"}),
         uinteger("at").desc("Epoch seconds."), str("message"),
         str("severity").oneOf({"warning", "error"}).nullable().desc("finding_cleared: the last one it had."),
         str("previous_severity").oneOf({"warning", "error"}).nullable(),
         str("class").nullable().desc("finding_*, fix: the finding's class."), str("subject").nullable(),
         str("title").nullable().desc("finding_*: what the class means."),
         uinteger("opened_at").nullable().desc("finding_*: when this occurrence began."),
         objectArray("evidence", "HealthEvidence").desc("finding_*: at that moment."), objectArray("subjects", "HealthSubject"),
         str("version").nullable().desc("server_started, version_changed."), str("previous_version").nullable(),
         uinteger("vault_id").nullable(), str("vault_name").nullable(), str("error").nullable().desc("sync_failed."),
         uinteger("run_id").nullable().desc("sync_failed, fix: the run's id in stats.vault.sync.runs (capability health.drilldown)."),
         str("action").nullable().desc("config_changed: the audit trail's action. fix: the rule (FixRule.id); actor is null when it was done by itself."), str("actor").nullable()}));

    out.push_back(model("HealthFindingMark",
        "What an operator said about a finding class (core/src/health/Findings.cpp to_json; health_finding_state).",
        {str("class"), str("subject").desc("\"\" for the whole server."),
         str("state").oneOf({"acknowledged", "silenced"}),
         str("severity").oneOf({"warning", "error"}).desc("The highest severity the mark covers."),
         uinteger("set_by").nullable().desc("The account's id; null once the account is gone."),
         str("set_by_name"), uinteger("set_at").desc("Epoch seconds."),
         uinteger("expires_at").nullable().desc("Epoch seconds; null: until the finding clears (acknowledged) or "
                                                "until turned back on (silenced)."),
         str("note").nullable()}));

    out.push_back(model("HealthFinding",
        "An active health finding with its state (core/src/health/Findings.cpp to_json).",
        {str("class"), str("subject"), str("card_id"), str("severity").oneOf({"warning", "error"}),
         str("title").desc("The card's title."), str("class_title").desc("What this class of finding means."),
         str("message"), str("href").nullable(), str("metric_key").nullable(),
         boolean("notifies").desc("Whether the class is worth interrupting someone for."),
         str("state").oneOf({"active", "acknowledged", "silenced"}),
         object("mark", "HealthFindingMark").nullable().desc("The mark behind the state; null while active."),
         objectArray("remedies", "HealthRemedy"),
         objectArray("evidence", "HealthEvidence").opt().desc("The numbers that raised it (capability health.evidence)."),
         objectArray("subjects", "HealthSubject").opt().desc("What it is about: which vaults, pools, services."),
         uinteger("opened_at").opt().nullable().desc("Since when it is open (epoch seconds); null: not known now."),
         uinteger("opened_count_7d").opt().nullable().desc("How often it opened in the last 7 days, this time included."),
         object("explanation", "HealthExplanation").opt().nullable(),
         objectArray("fixes", "HealthFix").opt().desc("What this server did about it, or offers (capability diag.fixes)."),
         object("likely", "HealthLikely").opt().nullable().desc("What is most likely behind it (capability diag.likely); null when that couldn't be worked out.")}));

    out.push_back(model("HealthFindingClass",
        "A class of health finding (core/src/health/Catalog.cpp to_json).",
        {str("class"), str("card_id"), str("title"), str("max_severity").oneOf({"warning", "error"}),
         boolean("notifies"), objectArray("remedies", "HealthRemedy"),
         object("explanation", "HealthExplanation").opt()}));

    out.push_back(model("HealthFindings",
        "The health answer (ops::health::list): the dashboard's status and counts as they are, the counts without "
        "acknowledged and silenced findings, the findings and the silences that are set for classes not active now.",
        {str("overall_status"), uinteger("error_count"), uinteger("warning_count"),
         uinteger("unattended_error_count").desc("Errors no mark covers: what still asks for a person."),
         uinteger("unattended_warning_count"),
         uinteger("checked_at").desc("When the figures were taken (epoch seconds)."),
         objectArray("findings", "HealthFinding"), objectArray("silences", "HealthFindingMark"),
         boolean("can_manage").desc("Whether this account may acknowledge and silence (admin.stats.manage)."),
         objectArray("fixed_recently", "HealthFix").opt().desc("What was fixed in the last day, also before it became a finding."),
         objectArray("catalog", "HealthFindingClass").opt().desc("With include_catalog: every class.")}));

    return out;
}

}
