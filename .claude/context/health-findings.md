# Health findings (classes, acknowledge, silence)

Design: `design/health/findings.md` (server half of the "Round out the Mac experience" epic,
vaulthalla/desktop#75; server issues #482, #483).

- **A finding is computed, never stored.** The dashboard cards raise it with `dashboardOverviewAddIssue`
  (`core/src/stats/model/DashboardOverview.cpp`). Its code is its **class** and is a contract: never reuse one for
  another meaning.
- **Evidence and subjects** (`health/Evidence.hpp`, design §2a): `dashboardOverviewAddIssue` takes a `health::Why` and won't compile
  without one. Build it from the values the rule compared, in the function that words the message; the invariant (every
  comparison holds, a `metric_key` names a card metric with that very value) is checked by `HealthEvidence.*`
  (`test_health_evidence.cpp`). Vault ids and counts, never a file's name or an operation's path. The overview and severity answers
  don't carry them; `health.findings.list` does.
- **Typed failures** (`diag/`, migration 229, capability `diag.failures`, `docs/admin/failure-codes.md`): `diag::Failure` is step, code,
  cause, `retryable`, the provider's answer and `detail` (the old line, kept in the row's own text column, never in the jsonb: the typed
  fields leave the node later and name no file). `diag/Catalog.cpp` is the one place for a code's words, cause, default retry and docs
  heading; codes are appended, never renamed (`FailureCatalog.*` checks the list, and the page line by line). **Classify where the error
  originates, never by text:** throw `diag::Error(reason, message)`, or give a typed exception the `diag::Reasoned` mixin; S3 answers and
  curl codes go through `storage/s3/Reasons.hpp`; errno, libpqxx, the pool and `ops::` refusals are read from the type by
  `diag::reasonOf`. Rethrowing in other words: pass `diag::reasonOf(e)` on, or `std::throw_with_nested`. A new `SyncStalled` takes a
  reason. Runs: `Event::failure` (of what most of its operations failed of) and `failed_operations` (kinds with counts, at most 16);
  a cancelled run has none. Told only where the reason is (`VaultSyncState`). Tests: `test_diag_failure.cpp`, `HealthSignalsDbTest`.
- **Fixes** (`diag/rules/`, migration 230 `diag_fix`, capability `diag.fixes`, `docs/admin/automatic-fixes.md`): `Rule.cpp` is the compiled-in
  table: detector over the typed failure of a bucket's newest run (`rules::Trouble`, never text), words, mode, one of the closed
  `Action`s, its switch (`fixes.rules.<id>`). A `static_assert` keeps an automatic rule to actions whose `traitsOf` change no setting,
  end no work and cost no more than a retry. `rules::Watch` (service `FixService`, every 30 s, `Hands` injected) acts; `db::query::fixes::Fix`
  decides **once per incident** (until the bucket had a success since; at least an hour apart) and settles each by the first run that
  ended since. A person applies an offer through `ops::fixes::apply` (ws `diag.fix.apply`, effect destructive; `vh diag fix`): Trigger on
  the vault, and `use_region` is an ordinary `ops::api_keys::update`. Told by `HealthFinding.fixes`, `fixed_recently`, events of kind
  `fix`, audit `diag.fix.apply` / `.outcome`. Not rules, on purpose: clock skew (signing with an offset lets syncs go on with wrong file
  times, and the newest version wins), a stale index (relisting spends what the vault's settings ruled out), the database pool
  (reconnects itself) and the mount (the watchdog remounts). New rule: table, switch in all config places, docs, `FixRules.*`. Tests:
  `test_fix_rules.cpp`, `test_fix_rules_db.cpp`.
- **Likely causes** (`diag/guess/`, capability `diag.likely`, `docs/troubleshooting/finding-out-what-is-wrong.md`): a compiled table of hints,
  pure (`causesOf(Facts)`), at most three, only "likely" or "possible". Of one `topic` the first hint that fits is told. **A hint's words are
  constants; whatever comes from outside is a `Fact::value`** (agents read both). A new hint needs a case with and one without its evidence in
  `DiagGuess.EachHintNeedsItsEvidence`, and a place to look that only looks. Facts are gathered per account in `ops::diagnose::addLikely`, for
  `health.findings.list` and `vh diag`, never in `health::snapshot()` (the notifier runs it every 15 s). `api_key.update` in the trail is
  what lets a changed key count.
- **`vh diag`** (`ops/Diagnose`, `shell/commands/diag.cpp`): every leaf but `fix` (destructive, so an agent needs a person's yes) is `CommandEffect::Read`,
  asks for the permission its data has elsewhere, and records nothing. The log and the settings are for super admins.
- **Redaction** (`diag/redact/Redactor`): anything that lets log text leave the server goes through it, with `ops::diagnose`'s names; it fails
  closed when they can't be read. No raw switch. A rule changes only with a planted value in `test_diag_redact.cpp`. Known limit: a name the
  server doesn't know, in an ordinary sentence. New kinds of names (a table with a `name`) belong in `db/query/health/Diagnosis.cpp names()`.
- **System health** (`system.health.*`): one class per check from `stats::model::systemHealthConcerns`, the one rule behind
  `SystemHealth::overallStatus`, too. `SystemHealth::unchecked` / `DashboardCardSummary::unchecked` name classes whose check could
  not run: a `catch` around a check adds its class there. `system.health.unhealthy` is gone (224 deletes its marks).
- **History** (`health/History.hpp`, migration 224, design §2b): `history::record` compares what is raised with the last event of
  each finding and writes only transitions. Called by `health::snapshot()` and by `annotate()` for a complete overview only
  (`DashboardOverview::complete`); a partial one neither clears nor drops acknowledgements. Classes that are unchecked, and
  those of a card that raised `.unavailable`, stay open. While the database is away, what opened is kept in memory with its
  time. `HealthNotifier::onStop` pauses it, or every upgrade would record stopped services. Tests: `HealthHistory.*`, `HealthHistoryDb.*`.
- **Events** (`ops::health::events`, ws `health.events.list`, `vh health events`): `server_start` (one row per process start,
  written by the notifier's loop), findings' transitions, failed `sync_event`s, and audit events of the actions listed in
  `ops::audit::configChanges`, which records no `audit.view`: the pages ask by themselves. A new setting with its own audit action belongs into that list.
  Every change of a setting is recorded in `ops::config`'s one commit and worded by `changesInWords` (architecture.md, "Saving settings");
  never log a section as JSON. A vault's settings: `ops::vault_settings` (same place).
- **Vaults by name:** each `add*Finding` of the storage card takes `VaultNames` (`db::query::vault::Vault::names`) for its message and
  subjects; without a name the number stands. A name that two vaults have comes with the owner ("photos (bob's)"), so no finding may take a vault's
  name from its own row when `names` has it. `HealthWording.*`.
- **Late is what a cleanup left behind** (`retention_stats.*`): "past retention" counts from two days (or two sweeps) after the time, as
  the audit trail is cleaned once a day; the preview cache is over its limit only if what was there before then doesn't fit.
- **Explanations** (design §2d): `FindingClass::explanation` and `shell` remedies (read-only lines; `<vault>` is filled in when
  the finding is about one vault). `HealthCatalog.EveryClassSaysWhatItMeansAndWhatToTry` fails without one and for a `vh` line
  that is no command. Capability `health.evidence`.
- **Drill-down** (design §2e, capability `health.drilldown`): ws `stats.vault.sync.runs` and `vh vault sync runs` (`ops::stats::syncRuns`,
  `requireVault` like `stats.vault.sync`, keyset paging by id); `RecentOperationError::id` and `health::Subject::recordId` (in the digest, so
  a new failure is pushed; from `OperationStats::recentFailures`, the newest eight of what the finding counts); `run_id` on a `sync_failed`
  event; trend `operations_failed` (`SnapshotService::addFailedOperations`: each sample counts from the end of the
  last stored one, one row for each five minutes it reaches into, stored as `delta_value` only, which the rollups add up and the trend
  reads when there is no value; a delta belongs to the rollup that holds its window's last second); `min`/`avg`/`max` on
  trend points from `stats_metric_rollup`. Tests: `HealthDrilldownDb.*`.
- **Sync runs** (`sync_event`): one still open when the server starts is closed as `cancelled` with `Event::kServerStopped` as its
  stall_reason (`Event::closeInterrupted`, from `main`, at the start and once more when the pools have stopped; never on a service restart).
  A pass somebody stops ends as `cancelled` itself, with the reason (`sync::StopReason`, `Local::settleStop`): `interrupt(reason)` from the
  controller, or the access gate's hold on its bucket. What a run did so far is on its row with each heartbeat (every 10 s at most). A
  cancelled run is no error, no stall and no reason to back off. An operation the stop cut off (`sync::isCutOff`: its request
  broken off, or refused by the hold) is `ScopedOp::cutOff`: one info line for the run, never a failure. What fails of something else
  in the same run counts. `stalled` is how a run ended: `sync_stats.active_summary` counts it until a later run of the same bucket succeeded or
  failed. What a run did is counted however it ended (`Event::countWhatWasDone`); what it put off (`ScopedOp::not_done`) isn't, though
  it counts as failed while the run goes on, as nothing may take the plan for done. `trigger`: `manual` a person, `webhook` only a
  bucket's notifications, `schedule` everything else. `error_message` is for people (`Event::readableError`): the raw text is in the
  log. `vh.cleanup_sync_events` (225) caps successes only and keeps the newest one of each vault and bucket, or an older failure
  would be a vault's latest run. Tests: `SyncRunTruthDbTest.*`.
- **`health::Catalog`** (`core/src/health/Catalog.cpp`) lists every class: card, title, worst severity, whether it is
  worth interrupting someone (`notifies`: every error; a warning only when something is wrong or waits on a person), and
  remedies. Normal work is no finding: queued or running operations only show as counts (`fillOperationsCard`; `OperationFindings.*`).
  Removing a class takes a migration that deletes its marks (223, 224): `unsilence` refuses a class the catalog lacks, so a
  silence without an expiry would be listed for good. A new code without a catalog entry fails
  `HealthCatalog.CoversEveryCodeTheCardsRaise`.
- **A card that isn't healthy or info has a finding** (`addUnexplainedFinding`, last step of every card): one without its own
  gets `<card id>.unavailable` (warning, doesn't notify: usually the database is away, which `system.db.disconnected` tells).
  Budget problems are one finding on one card (`dashboardOverviewBudgetSeverity`'s comment); a card's severity is that of its own.
- **Ordinary answers are no filesystem errors:** `FuseStats::isExpectedError` (rmdir of a full folder, mkdir of one that is there, mv
  between vaults, a read-only vault). ENOENT other than from a lookup stays an error: the kernel has looked it up before.
- **An operation's error quotes paths:** `operationFailureText` tells known reasons in fixed words, read behind the last path
  (`storage::transferRefusal` ends the engine's text with one), and any other text only when it
  names no file. Stalled ones are listed row by row (`OperationStats::stalledNow`).
- **Measured over a window, never a lifetime counter:** `system.fuse.error_rate_*` from `FuseStatsSnapshot::alertableErrorRate60m`
  (minute slots in `FuseStats`, unset under 100 operations); the database's from `DbCounterHistory` (in memory, one sample a
  minute, seeded once per process from the `system.db` rows of `stats_snapshot`). `dbConcerns` is the one rule behind the
  database's status, findings and metric tones: connections, oldest transaction, deadlocks in 24 h. The cache hit ratio (60 min) is
  shown and never judged (Cooper's decision: PostgreSQL's performance isn't Vaulthalla's to answer for). Tests:
  `DbCounterHistory.*`, `DatabaseCard.*`, `OperationFindings.*`, `FuseStatsTest.*`, `HealthSignalsDbTest.*`.
- **`system.pricing.source_undecided`** (#547, card `system.pricing_catalog`, warning, notifies, remedy
  `/settings#pricing`): one per node while `pricing.source_policy` is unset, `pricing.enabled` is true and the node has a
  priced S3 upstream (`pricingSourceDecisionNeeded`); raised by `stats::model::addPricingSourceFinding` (the literal
  stays in `DashboardOverview.cpp` for the coverage test). Cleared by choosing a source or by the administrative switch.
- **`system.pricing.price_bot_unavailable` / `.price_bot_crashing` / `.price_bot_config_refused`** (#547 change 4,
  card `system.pricing_catalog`, warning, notify, remedy `/settings#pricing`): from `managedPriceBotStatus()` via
  `stats::model::addManagedPriceBotFindings`, only while the managed price bot is `needed` and `supported` (never on
  macOS). Unavailable: not installed, refused (untrusted, contract, usage, key) or `upgrade_refused`; crashing:
  `crash_finding` (3 crashes in a row); config_refused: refused with exit 78. Tests: `PriceBotStatus.*`.
- **`system.storage.sync_failing`** (card `system.storage`, error, notifies, remedy Health › Storage): one per node, naming
  the vault ids whose last `sync::Event::kFailingRuns` (3) finished passes all ended in error
  with each one's last error (`db::query::sync::Event::vaultsFailing`, `addSyncFailingFinding`). Passes a budget stalled don't count (a finding of
  their own). Tests: `FsColdCacheDbTest.*Sync*`.
  Its evidence counts the failures since the last success, and message and subjects have the vault's name.
  Both sync findings and the `sync_state` of a vault (`ops::vaults::SyncStates`; `storage.vault.list`, `.get`, `.accessible.list`) are made
  of `stats::model::SyncTroubles`, so they can't disagree. `sync_state` is for whoever may see the vault; its `reason` only for those who may
  read the vault's runs (`ops::stats::canViewVault`) or the findings. The console reads it there (`features/vaults/troubles.ts`), never from
  the findings. Tests: `SyncFindingsDbTest.AVaultsStateSaysWhatTheFindingsSay`, `StatsAccessTest.AVaultSaysWhetherItsSyncsWork*`.
- **`system.storage.sync_stalling`** (card `system.storage`, warning, notifies, remedy Health › Storage): the buckets in use whose last 3
  finished passes all stalled, each with the last one's reason as the subject's detail (`Event::bucketsStalling`,
  `addSyncStallingFinding`). One state, one finding: `stallHasItsOwnFinding` leaves out the reasons other classes report
  (`files_unsent`, `bucket_stopped`, `bucket_ahead`, `low_disk`, `pricing.blocked`, `remote_read_only`, `remote_unavailable`,
  `manifest_unpublishable`), and a vault in `sync_failing` isn't told here. A new `SyncStalled` whose state has a finding goes into
  that list. Tests: `SyncFindingsDbTest.*`.
- **`system.storage.sync_stands_still`** (card `system.storage`, warning, notifies): a run without a sign of life for an hour
  (`rules::standingStill`, `addSyncStandsStillFinding`), only while it runs in this process at work that beats: `Local::quietWork` (key
  rotation, trash, at-rest repair) may be silent for hours. Offers `restart_sync` (`sync::Controller::restartPass`, `StopReason::Restarted`).
- **`system.storage.bucket_ahead`** (card `system.storage`, error, notifies, remedy Health › Storage): one per node, naming the
  vaults whose bucket holds a newer state than this server remembers, and apart those whose bucket changed while it only
  watched (`db::query::vault::RemoteAhead::waiting`, `addBucketAheadFinding`; `design/sync/restored-server.md`). Cleared by
  `vh vault remote catch-up`. Tests: `RestoredServerDb.*`.
- **`system.storage.low_disk`** (card `system.storage`, warning, an error once new files are refused, notifies, remedy
  Health › Storage › Disk and trash): one per node, from `trash::diskState()` (`addLowDiskFinding`): less free than
  `trash.low_space`, or rows that ended with `emptied_why` disk within `trash::kTellFor` (24 h), because emptying the trash
  often ends the low disk at once and nobody would hear of it. `trash::describe` words it for `vh status`,
  `vh trash server` and `trash.server.get` too. Tests: `TrashTest.*Disk*`.
- **`system.storage.local_limit_unmet`** (card `system.storage`, warning, doesn't notify, leaves the card's severity alone,
  remedy Health › Storage): one per node listing the vaults with more on this disk than their limit and nothing left that may
  be freed (`db::query::fs::LocalSpace::unmet`, `addLocalLimitFinding`); what is only waiting, as an upload does
  (`local_space::temporary`), doesn't count. Recorded by `vault::local_space::enforceLimit`;
  cleared when a pass meets the limit, or it is changed or removed. `vh status` lists them too, without changing the status.
  Test: `LocalSpaceTest.OverTheLimitTheLeastRecentlyUsedGoFirst`.
- **`system.storage.files_lost`** (card `system.storage`, error, notifies, remedy Health › Storage): files that are neither on
  this disk nor in a bucket: a sync found the object of a file without local bytes gone or replaced (`file_lost`,
  `db::query::fs::LocalSpace::recordLost`). It has counts and vault ids; `vh fs store <vault> /` names the files. A row goes when the object is back, the file is here again or
  is deleted. Test: `HybridVaultTest.ALostFileIsAHealthFindingWithoutItsName`.
- **`system.storage.bucket_stopped`**, **`.files_unsent`**, **`.never_sent`** (card `system.storage`; error, warning, warning; the first
  notifies): the rule for bucket vaults (`bucket-rule.md`, `addBucketFindings`): a bucket that isn't the one its vault knew, files
  that wait because of the rule, and files an upgraded mirror sends for the first time (told for a week). Test:
  `test_bucket_rule.cpp`.
- **`system.storage.server_joined`** (card `system.storage`, warning, doesn't notify): vaults that another server joined within the
  last week, so that its changes apply here (`BucketRule::joinedVaults`). Test: `MirrorAndSync.DoTheSameWithAServerThatJoined`.
- **`system.storage.outside_changes`** (card `system.storage`, warning, notifies, remedy `/sync`): large changes made in a bucket without
  Vaulthalla, those whose kept versions have an end, and those whose versions had to go (`sync::outside::pressing`,
  `addOutsideChangesFinding`, `outside-changes.md`). Vault ids and counts, no file's name. The operator's email about it is
  `sync::outside::tick`'s own. Test: `OutsideChangesTest.TheHealthOfTheServerNamesTheVaultButNoFile`.
- **`system.storage.cloud_stays`** (card `system.storage`, warning, doesn't notify): hybrid vaults with files stored in the cloud
  that can't leave this disk for a reason that doesn't pass by itself, such as an archive tier nobody agreed to
  (`vault::local_space::Mover::stuck`, `addCloudStaysFinding`).
- **`system.storage.opaque_copy_behind`** (#554 slice E2, card `system.storage`, max severity error, notifies, remedy
  `/linked-servers/mirrors#opaque-copies`): one per node listing every accepted opaque copy on this server's core side
  (vault id, link id, and the reason of a failed one) that needs attention (`db::query::mirror::OpaqueLinkPublish::
  behindSince`, `addOpaqueCopyBehindFinding`): every failed one (a reason that needs a person) at once, as an error;
  every one only behind or publishing (still retried) once `opaque_link_publish.behind_since` (migration 188) is more
  than `stats::model::kOpaqueCopyBehindAfter` (24 h, a constant, no config key) ago, as a warning. One finding, error
  if any listed copy failed. Cleared when each is current again (`behind_since` NULL). Tests: `OpaqueCopyBehindFinding.*` (DB-free),
  `OpaquePublisherDbTest.ACopyBehindForADayRaisesTheHealthFindingAndCurrentClearsIt`.
- **`system.storage.opaque_copy_removed`** (#554 slice G1, card `system.storage`, error, notifies, remedy
  `/linked-servers/mirrors#opaque-copies`): one per node listing the core's opaque copies whose host's operator removed
  them (rows ended `host_removed`, `db::query::mirror::OpaqueLinks::removedByHost`, `addOpaqueCopyRemovedFinding`),
  raised at once. Cleared when the row is swept (30 days after it ended) or a newer copy of that vault is linked with
  that server. Copies of a vault pending deletion are not in `opaque_copy_behind` (nothing is published to them then).
  Tests: `OpaqueTeardownDbTest.TheHostsOperatorRemovesALinkedCopyTheOwnerIsToldAndWarnedAndANewCopyClearsIt`.
- **`system.storage.aws_credentials_failing` / `.aws_certificate_expiring` / `.aws_access_keys`** (card `system.storage`,
  `addAwsFindings` over `aws::overview()`, `.claude/context/aws-roles-anywhere.md`): one each per node. Failing: a Roles
  Anywhere session whose last attempt failed, a warning while the session in hand works, else an error. Expiring: a
  certificate file under 14 days or the node's AWS authority under 90, an error once expired. Access keys: advice
  (warning, does not notify, leaves the card's severity alone), cleared by converting them. Tests: `AwsHealth.*`.
- **State** is `health_finding_state` (migration 172), one row per (class, subject): `acknowledged` (this occurrence;
  removed when it clears or gets worse) or `silenced` (the class; optional expiry; does not cover a higher severity).
  The rules are `health::resolve` (pure); `health::snapshot()` applies them and deletes stale rows.
- **Severity is never rewritten** ("stats never fake health"). Clients get `state` per finding and the
  `unattended_*` counts; `overall_status`, `error_count` and `warning_count` are what they always were.
- **Who:** read = `admin.stats.view`; acknowledge, silence, unsilence = `admin.stats.manage` (bit 1 of
  `admin_role.stats_permissions`; built-in super_admin only).
- **Surfaces:** `ops::health` behind ws `health.*` and `vh health`; the push below. `stats.dashboard.overview` / `.severity` are
  annotated in the ws handler (`health::annotate`).
- **Agents read only:** `vh health ack|silence|unsilence` are in `mcp::exclusions()`, and `health.finding.` is in
  `Router::isScopedDeviceForbidden`. Tests: `HealthFindingAgents.*`.
- **Remedies** are data naming a place (`open`), an existing ws command (`command`, none yet) or a line for a terminal (`shell`);
  there is no remedy endpoint. The console shows only `open` ones so far.
- **Push** (§6; `protocols::ws::HealthNotifier`, service `HealthNotifier` in runtime::Manager next to
  `FsChangeNotifier`): ws `health.subscribe` → `{revision}` (admin.stats.view; effect read, so a read-scoped device
  may) and `health.unsubscribe`. While any session is subscribed the service evaluates `health::snapshot()` every
  15 s on its own thread and bumps the revision when `health::digest` changes; without one, every 60 s for the history. The first
  subscriber after none evaluates on its own thread, so its answer's revision is current. `ops::health` calls
  `health::stateChanged()` after each acknowledge, silence and unsilence, which reaches the notifier
  (`health::setStateListener`) and makes the next pass (every 250 ms) evaluate at once. Event
  `{"command": "health.changed", "data": {revision, overall_status, error_count, warning_count,
  unattended_error_count, unattended_warning_count, uptime_seconds}}`, no findings (`runtime/Uptime.hpp`; `stats.system.health`
  has it, too). Permission re-checked every 30 s; a session that
  lost it gets `{revision, "subscribed": false}` and nothing else. One pending event per session, built from the
  newest evaluation when it goes out, held while `Session::queuedFrames()` is at 64. The subscription lock is never
  held while the findings are read. Capability `health.push`.
- **Tests:** `core/tests/unit/test_health_findings.cpp` (`HealthPushDb.*` for the push, driven by explicit times
  through `tick(now)` and the delivery seam), `contract/models_health.cpp`. A test replaces the source of findings
  with `health::setActiveSourceForTesting`.
- **Console** (#483, `web/src/features/health/findings/`): the overview's findings (`overview/Attention.tsx`, from
  `health.findings.list {include_catalog: true}`) show three, the rest behind a count, each with its state; `can_manage` accounts get Acknowledge,
  Silence (`SilenceDialog`, lazy: 1 h, 24 h, 7 d, until turned back on; note up to 500 UTF-8 bytes as the server counts
  it), Turn back on and each `open` remedy whose href is a console path. One that clears says "Resolved at …" and then goes; a finding opens the inspector (`?finding=<class>`). "N silenced" lists silenced findings and the
  answer's `silences` (titles from the catalog). Change answers replace the cached list (catalog kept) and the
  severity rollup. The top bar badge (`HealthIndicator`) reads the unattended counts (`badgeFor`: all seen = "Nothing
  new", never green). `push.ts` holds one ref-counted
  `health.subscribe` while the top bar or any health view is mounted (capability `health.push` via `lib/hello.ts`),
  invalidates the findings, the severity and the overview on each `health.changed`, resubscribes on every socket open, and reports
  "subscribed" so those reads stop polling; `"subscribed": false`, a dropped socket or no capability means polling.
  Words in `copy.ts`, rules in `model.ts` (both unit-tested); `tests/e2e/health.spec.ts` scripts it offline.
- **Not built yet:** email following findings; Desktop's view of evidence, events and explanations.
