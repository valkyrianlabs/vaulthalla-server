# Testing and local verification

## Surfaces → proof

| Changed | Minimum proof | Stronger proof |
|---|---|---|
| `core/**` C++ | `meson compile -C build` (unity build) | `meson test -C build --print-errorlogs` (unit, DB-backed), `make itest` (Tier A, private instance), `tools/harness/vhh.sh run --target launch` (Tier B) |
| `web/**` | `pnpm --dir web typecheck && pnpm --dir web lint` | `pnpm --dir web build`, Playwright `pnpm --dir web test:e2e` |
| `release.toml`, `.release/`, `VERSION`, version targets | `vlr check && vlr version check` | `make deb` (local release rehearsal: prepare + build + validate in a worktree of HEAD) |
| `debian/**`, `deploy/systemd`, `deploy/psql` | `bash tools/dev/verify.sh packaging` (`tools/contracts`) | `make deb`, then install it on the dev VM (never on vh-storage; `/lab`) |
| `deploy/lifecycle/**` | `bash tools/dev/verify.sh lifecycle` | a dev VM `vh setup …` run |
| `docs/**` | `python3 .claude/skills/payload-markdown/scripts/check_payload_markdown_doc.py <files>` | `pmdocs validate --source server` |
| `bin/**` shell | `bash -n <script>` (and `/bin/bash -n`: 3.2 on macOS), `tools/contracts/test_dev_instance_contract.py`, `bin/tests/kill_dev_artifacts_classifier.sh` | `make dev-plan` (macOS, prints every privileged step); `make test` / `make itest` (isolated); a `make dev` cycle only after asking |

`bash tools/dev/verify.sh <profile>` wraps the common profiles. See the `/verify` skill.

## Build dirs

- `build/`: the working dev build (`meson setup build -Dbuild_unit_tests=true`; the default buildtype is `debug`,
  i.e. -O0, which is what PR CI builds and tests with `-Dwerror=true`). `make clean-full` wipes the build dirs.
- Compile-time layout: unit-test objects are their own `vh_unit_test_objects` target ahead of the library (ninja
  starts them first), always -O0, linked whole into `vh_unit_tests`. -O0 compiles use precompiled headers
  (`core/pch/`): tests always, the library only when the buildtype is -O0. Optimized builds never use a PCH: GCC
  drops `#pragma GCC diagnostic`/`push_options` state across one (see the header comments).
- `make build` is **broken**: it calls `conan install . -r vaulthalla` but there is no conanfile. Use meson directly.
  Tests never use `build/`: they build `build-itest/` (pinned options, configured only when they differ).
  The compile is bounded (`itest_build_jobs` in `bin/tests/lib/itest.sh`): `VH_BUILD_JOBS` when set, otherwise one job
  per 2.4 GiB of memory available now (at least 2, at most one per processor), as `ci/run-ci` sizes it. Unbounded,
  ninja ran processors + 2 sanitizer compiles and was OOM-killed on a 32 GB, 18-processor box.
- **Zero-warning bar (2026-10-04):** the tree builds with no output but `[n/N]` progress at `-O3 -Werror`, both unity
  (`meson setup build-o3 -Dbuildtype=release -Dwerror=true -Dbuild_unit_tests=true -Dintegration_tests=true`) and
  per-file (the same plus `-Dunity=off`; `core/meson.build` forces `unity=on` on `lib_usage_native`, so drop that
  override in a scratch copy). Unity hides missing includes; check per-file before calling a warning fix done. The
  one suppression is `core/include/compat/gcc_variant.hpp` (force-included for GCC): a libstdc++ `<variant>`
  `-Wmaybe-uninitialized` false positive reached through `pqxx::params`. Fix warnings at the source; don't add flags.

## Isolated test runs (setup, credentials, cleanup)

- One-time host setup: `sudo tools/harness/bootstrap.sh` (Python 3.14 venv, the `vh_harness` PostgreSQL role with its
  settings in the root-only `/var/lib/vaulthalla-harness/db.env`, the `vhh-actor-NN` nologin accounts). The run path
  never installs or changes the host; `bin/tests/lib/itest.sh` only checks the setup (preflight) and points here.
- Every run gets its own database, owned by `vh_harness`, dropped afterwards (`make test`: empty, the suites build their
  schema; `make itest`: cloned from the migrated template `vh_harness_tpl_<hash of deploy/psql>`, built once per
  migration set by `vh_migrate` = the daemon's SqlDeployer; `ITEST_DB_TEMPLATE=0` starts empty to cover migrations).
  No role is rotated or dropped, no repo env file gets credentials, nothing is installed into `/usr`.
- Guards in code: test mode takes all five `VH_TEST_DB_*` from the environment or throws (no fallback to the configured
  database or `/run/vaulthalla/db_password`; no repo env file is read); `nuke_and_recreate_schema_public`
  refuses outside test mode or on a database that isn't `vh_harness_*`/`*test*`; test instances refuse to start on
  `vh-storage*` or inside `vaulthalla.service`.
- `bin/tests/prove_isolation.sh`: fingerprints `/usr` binaries, env files, the dev service, role password hashes,
  databases and dev DB content, runs `make itest`, `make test` (subset) and a launched Tier B run, and requires no
  change (passed 2026-10-12, ~45 s). `make clean-test` drops leftovers of interrupted runs only.
- The retired shared `make run_test` (it installed an ASan build over `/usr`, rotated the `vaulthalla_test` password into
  the dev daemon's env file, could truncate the dev DB, ran `DROP OWNED` cluster-wide) is gone; `run_test`, `run-test`
  and `proof` are aliases of `itest`. `bin/tests/retire_legacy_test_env.sh` removes its leftovers once, explicitly.
- Audit: `~/VAULTHALLA_RUN_TEST_AUDIT.md`.

## DB-backed unit tests

```bash
make test                                              # whole vh_unit_tests binary, 4 jobs over per-run DBs (~2 min)
make test ARGS="--gtest_filter='RoleParity*'"           # or: bash bin/tests/run_unit.sh -- --gtest_filter=...
```

`run_unit.sh -j N` (default `VH_UNIT_JOBS` or 4) runs 3N shards of whole suites (`VH_UNIT_SHARD=<i>/<n>`, split in
`tests/unit/gtest_main.cpp`), N at a time, each on a database of its own; logs in `<build>/unit-logs/shard-<i>.log`
(printed at the end), `--gtest_output=json:F` writes `F.shard<i>`. `-j 1` is one process on one DB, streamed (macOS
always). CI's DB-free run uses gtest's own sharding (`tools/dev/ci-test.sh`). Every test process gets a private `TMPDIR`
(`/tmp/vh-unit-XXXXXX`, removed at exit), so the test-mode default paths and fixed scratch names never meet another
process's. Test-only speedups, all refused outside test mode and never set by the daemon: Argon2id at libsodium's
minimum cost (`hash::setMinimalPasswordCostForTesting`, set in `gtest_main.cpp`), a TOTP clock tests advance instead
of sleeping for the next 30 s step (`totp::advanceClockForTesting`, reset in TearDown), a shorter shell-server request
timeout per test (`shell::Server::setTimingForTesting`). Shared fixtures: `tests/helpers/db_suite.hpp`
(`vh::test::db::Suite`: env check, fresh schema, seed, runtime, scratch root; every schema reset also starts the fs cache and
the storage engines (and the mirror and opaque-vault gates) over, `resetIdKeyedState`: they are keyed by ids the new schema reuses, and a stale File cached under
a new Directory's id corrupted the heap of a later suite under ASan, `DbSuiteIsolation.*`; an unseeded schema gets no fs
cache, since there is no root entry to start one from), `web_session.hpp` (ws sign-in, TOTP,
passkey, device approval helpers, `AuthRuntime`), `share_fakes.hpp`, `s3_gateway.hpp`, `bytes.hpp`,
`rewrap_fixture.hpp`, `http_upload.hpp`, `parity.hpp`. 2026-11-06 on the dev box: the DB run went from 1,072 s (one
process) to ~2 min, CI's DB-free run from ~121 s to ~16 s.

Manual validation only, never CI: no CI job starts a test database, so the DB-backed suites skip there. Files whose
every test is DB-backed start with `// vh-test-tier: db-only`; CI builds with `-Ddb_tests=false`, which doesn't compile
them (tools/contracts/test_db_test_tier_contract.py). Files that mix DB and plain tests stay unmarked so CI keeps the
plain ones; mark a new file only when none of its tests runs without `VH_TEST_DB_*`.

The tests run as you (not root), with the role's settings only in the test process's environment.

On macOS, `make test` needs no host setup and no sudo (#217): it sources `tools/macos/env.sh`, builds the same
`build-itest` options (ASan/UBSan) and runs `vh_unit_tests` against a cluster of its own (`tools/macos/test-db.sh up`
in `$TMPDIR/vh-unit-pg-<pid>` on a free port, or `VH_TEST_PG_PORT`), removed on exit (`--keep-db` leaves it
running), with `ASAN_OPTIONS=detect_container_overflow=0` (libc++ false positives, see macos.md). A cluster started
by hand is never reused or torn down. `make itest` (and `run_proof*.sh`) refuses on
macOS with a pointer to `make test`: Tier A needs a kernel FUSE mount, /proc and sudo. The test scripts stay bash 3.2
compatible (`/bin/bash -n`); `itest_abspath` in `bin/tests/lib/itest.sh` replaces GNU `realpath -m`.

PCR 7 policy (#351): `TpmPcr7Test*:PcrDrillTest*` in `test_tpm_sealer.cpp` run on a private swtpm (PCR 7 extended through
`PrivateSwtpm::extendPcr7`, a recovery boot is `reboot()`); they skip without swtpm or where `sealingUnusable()` (the CI
container's TPM can't unseal what it seals), so run them on the dev box. DB-free gate/health tests: `SealingPolicy*`.
`PrivateSwtpm` serves Unix sockets under the temp dir like the managed unit (`/tmp/**` is inside the stock swtpm
AppArmor profile; elsewhere it denies the bind). `TpmSealerTest.OnTheManagedSwtpm*` declares it the managed swtpm
(`sealer::setManagedTctiForTesting`) and checks TPM2_Clear off / platform hierarchy disabled, also across a reboot;
`KeyProviderPermissionsTest*` covers the start-time 0700/0600 tightening (no TPM).

MFA (#354-#360): `--gtest_filter='MfaSignInDb*:StepUpDb*:MfaPolicyDb*'` (DB-backed; TOTP/recovery tests inject test MFA
keys with `auth::mfa::keys::setForTesting` where sealing can't round-trip); DB-free `Mfa*:StepUp*:MfaBackoff*`; key import (#398, db-only, simulated host via `Manager::createForTesting`) `MfaKeyImportDb*`. Tier B
reset parity (ws vs `vh`, private daemon, root): `VHH_WS_LIVE_BUILD=<build> python -m unittest
tools.harness.tests.test_mfa_reset_live` with `VH_TEST_DB_*` from the harness db.env, run from a checkout the
`vhh-actor-NN` accounts can traverse (the CLI connector runs the venv's python as them; a checkout under a 0750 home
fails with EACCES). Browser: `web/tests/e2e/mfa.spec.ts` (needs `VAULTHALLA_E2E_MFA_VH`, see its header).

CLI ↔ ws parity for families migrated to `core/ops/`:
`--gtest_filter='*Parity*:OpsGroups*:AuthPasswordChange*'` (groups, roles, API keys, vaults and the accessible-vaults list, users, S3 gateway,
pricing/config, sync conflicts). The whole binary takes ~2 minutes against local DBs (`run_unit.sh`, 4 jobs). A parity case
runs one logical operation through `shell::Router::executeLine` and through the ws handler, for every seeded admin
role, and compares allow/deny (against an oracle from the role's permission bits) and resulting DB state, never text.
New families add a `test_ops_parity_<family>.cpp` on the same pattern.

Teardown order (#385, #389, #397): nothing a suite starts may outlive it. `gtest_main.cpp` installs a `SessionLeakGuard`
that fails any suite leaving ws sessions in `runtime::Deps`' session manager (and drops them before the next suite),
and `main` joins the resumable-upload workers and calls `Deps::releaseSessions()` before returning, as the daemon does. A suite running a listener tears down
in the product's order: close the listener and its sessions, wait for its HTTP connections
(`waitUntilNoDeviceSessionsAlive`), `resumable::Service::shutdown()` if it uploaded, stop and join the io threads,
`Deps::releaseSessions()`, then destroy the io_context. Exit-time crashes after "PASSED" (SIGSEGV in a websocket
stream destructor, macOS "mutex lock failed", "terminate called without an active exception") are this class.

The listener clients (`tests/helpers/device_client.hpp`, `relay_browser.hpp`) wait up to 60 s per step
(`client_deadline.hpp`): the first `meta.hello` or `meta.contract.get` of a process builds the whole command contract,
about 9 s with sanitizers on a busy dev host. Don't write a test that waits for a step to time out.

**Never print or commit secret values.** DB auth problems mean the harness role's settings and the role disagree:
re-run `sudo tools/harness/bootstrap.sh` (it never rotates an existing role's password; remove the settings file first
to re-key).

## Manifest applier suites

DB-free: `ManifestReconcile*:ManifestReconcileProperty*` (test_manifest_reconcile.cpp; the property tests run 300
seeds each, ~5 s at -O0, print the failing seed, and `VH_RECONCILE_SEED=<n>` reruns one), `ManifestBaseCopy*`,
`ManifestDocument.*Snapshot*`, `ManifestContent.*Snapshot*`, `ManifestPublish.AColdStart*`. DB-backed:
`ManifestDbTest*` (base copy, cold start, applying marker, snapshot uids), `SqlDeployerHistoryDb.ManifestApplier*`
(migration 145), `ManifestApplyDb*` (the applier on a real opaque_v1 cloud vault: every step, idempotence and the solo
pass's one HEAD, compare-and-set skips, crashes between operations, deferral of open files, the real trash form, lost
rounds, union without a base copy, share links), `VaultRecoverDb.ARestoreKeepsEachSnapshotsUid`. The interleaving
suite's `ManifestVersionLogFaults.WithTheApplier*` runs writers with model databases (`Scenario::model_db`).
The mirror drill (`vhh drill mirror`, `vhh/drill_mirror.py`): two daemons on one versioned fake bucket, B restored
from A's with a kit by the real `vh vault join --kit` (experimental flag first off, then on); every phase requires one
recorded root and equal FUSE views on both, then the replica set: a third writer, a fourth refused, leave, remove of
a dead replica, rotation refused while replicated and done once solo, a join that delivers the new key. Its findings are DB tests in `ManifestApplyDb*`,
`ManifestReconcile*`, `VaultRecoverDb.RestoresTheVault*`, `SqlDeployerHistoryDb.FsEntryMtimeMigration149*`.

## Cloud relay suites

`test_cloud_relay_protocol.cpp` is DB-free (tickets, the key proof, the read-only walk of every ws command);
`test_cloud_relay_db.cpp` needs `VH_TEST_DB_*` (relayed streams through the real listener, `CloudRelayService` against
a fake relay and a fake cloud over the http seam). `CloudRelayServiceTest.AgainstTheRealRelay` runs only with
`VH_TEST_CLOUD_RELAY_BINARY=<vaulthalla-cloud-relay>` (built from vaulthalla/cloud in a scratch copy:
`meson setup <scratch>/build && ninja -C <scratch>/build vaulthalla-cloud-relay`); it spawns the relay on a free
loopback port with a generated `relay.yaml` and carries a browser stream through it. Design: `design/cloud/relay.md`.

## File recovery suites

DB-backed ones skip without `VH_TEST_DB_*` (run them with `make test ARGS="--gtest_filter='Recovery*:S3Versioned*'"`).
Design and invariants: `recovery.md`.

| Suite (file) | Covers |
|---|---|
| `RecoveryKeysTest`, `RecoveryKeysDbTest` (`test_recovery_keys.cpp`) | historical key snapshots, streaming re-seal, retired-key guard, export `historical_keys`, mid-rotation key load |
| `RecoveryModel`, `RecoveryJson`, `RecoveryDbTest` (`test_recovery_db.cpp`) | model text/JSON forms; every `db::query::recovery` query on migration 111 |
| `RecoveryStoreNames`, `RecoveryStoreTest` (`test_recovery_store.cpp`) | blob layout, link capture, dedupe, abort/commit, orphan sweep, quota in `freeSpace`, purge |
| `PassLeases`, `SyncRemotesDb`, `ETagProof`, `ReadFrom` (`test_sync_remotes.cpp`) | several remotes in one vault, before a command can add a second: the exclusive lease against running remote passes, its waiting mark and the maintenance round (injected clock); an AWS-like and a B2-like fake bucket behind one engine: each pass touches only its index, manifest chain and event; a lost or missing object is sent from disk or from the other bucket; `filling` to `active`; read order and "archived" against "unavailable"; trash, envelopes and tiers per bucket; a wrong checksum fails an upload; every refusal in both directions |
| `TrashTest` (`test_trash.cpp`) | the trash (`trash.md`): files wait their time here and in every bucket, whatever passes do; restore (name in use, bucket-only and archived content), empty by hand, low disk, repeated saves, permissions, step-up, agents. `versioned::trashTimeIsOver(vault)` ends every wait |
| `RecoveryVersionsTest` (`test_recovery_versions.cpp`) | local versioning capture/no-capture, off path, retention, upstream backlog replay order |
| `RecoverySnapshotsTest` (`test_recovery_snapshots.cpp`) | snapshot capture/skips, mode gate, dedupe, quotas, RBAC, crash cleanup, deletion |
| `RecoveryLocalRestoreTest` (`test_recovery_local_restore.cpp`) | local plans/restores: original and alternate destinations, conflicts, re-seal across rotations |
| `FormatMigrationTest` (`test_format_migration.cpp`, DB-free, CI) / `FormatMigrationDbTest` (`test_format_migration_db.cpp`, db-only) | local conversion to VHF1 (#372): digests, crash at every step + restart (sidecar recovery, store sweep), hard-linked blobs once, no plaintext on disk, refusals, rotation/salvage, pacing / snapshots, local versions and retired-key generations restore after conversion, status, blocked during rotation |
| `RecoveryProviderTest` (`test_recovery_provider.cpp`) | version index, provider points, point-in-time plans, provider copy / bounded transfer |
| `RecoverySmartCacheTest` (`test_recovery_smart_cache.cpp`) | release-blocking acceptance: cache vault, history only in the bucket, restore without a second upload; one manifest publish per pass (#248: first pass, early stop, a manifest written after the LIST never replaces the listed index) |
| `RecoveryPolicyTest`, `RecoveryDisclosureToken`, `RecoveryManifestRule` (`test_recovery_policy.cpp`) | status/update/disclosure/suspend/costs ordering, R2 refusal, protection, adoption, retention lifecycle |
| `RecoveryCostModel`, `RecoveryCostCatalog` (`test_recovery_costs.cpp`) | golden decimals from the signed fixture `core/test-assets/pricing/catalog`, ranges, illustrative, unpriced |
| `PriceBotContract`, `PriceBotSupervisor`, `PriceBotStatus`, `NodePublisherKey` (`test_price_bot_supervisor.cpp`) | the managed price bot's state machine with a fake host and explicit times (start conditions, contract refusal, every exit status, backoff and its reset, hang, shutdown, executable replacement, provider change, disabled/undecided, one offer per release), parsers, findings, the node key; `PriceBotRealBoundary` is opt-in: `VH_TEST_PRICE_BOT_BINARY=<built bot> build/core/vh_unit_tests --gtest_filter='PriceBotRealBoundary*'` (not through run_unit.sh, which clears the environment) |
| `PriceCatalogOwnBot` (`test_price_catalog.cpp`) | the node's own catalogs: verified under the node key, rollback, refused while off/undecided, Cloud Fallback fetching the hosted catalog only while the own source cannot serve |
| `PriceCatalog`, `PriceCatalogPinnedKeys` (`test_price_catalog.cpp`) | hosted catalog: goldens verify, tampering/missing sig/other key rejected, empty pinned set fails closed, expiry STALE, failed-provider note, upstream-only fetches, off switch, refresh schedule and backoff (fake transport, injected clock); `TheShippedSetIsNotEmpty` fails until the production key is pinned |
| `RecoveryUsageLedger`, `RecoveryUsageDbTest` (`test_recovery_usage.cpp`) | per-vault UTC-day counters, request tags, first put/overwrite/delete classification, failed flushes |
| `RecoveryParityTest` (`test_ops_parity_recovery.cpp`) | CLI ↔ ws verdicts and state for `vh vault recovery` / `snapshot` / `recovery` |
| `S3VersionedOps*`, `S3VersionedFake` (`test_s3_versioned_ops.cpp`) | the real `s3::Controller` versioned ops (signing, parsing, metering, lock) and the `VersionedBucket` fake (DB-free) |
| `RecoveryProviderTest.AnR2VaultRefusesProviderVersioningAndKeepsLocalSnapshotsLocal` | R2: provider versioning refused, nothing sent; local snapshot → overwrite → restore on the same vault, 0 data-plane/admin requests (was the live `R2VersioningRefused`) |

Helpers: `tests/helpers/{recovery_local,recovery_pricing,recovery_provider_harness,versioned_bucket}.hpp`. Contract:
`tools/contracts/test_backing_writers_contract.py` (no in-place writer of vault backing files; `verify.sh packaging`).
Web: `web/tests/e2e/recovery.spec.ts` (scripted ws answers; see `web-client.md`). No Tier A/B recovery scenario yet.

## Rich-preview / HTTP suites

| Suite (file) | Covers | Needs |
|---|---|---|
| `GcmCtrDecryptAt`, `GcmFileReaderTest`, `GcmStreamVerifier`, `GcmOneShot`, `EncryptionManagerKeys`, `EngineReader`, `HttpRange` (`test_gcm_range_reader.cpp`) | CTR positioning at every block boundary vs authenticated decrypt, OpenSSL/libsodium interop, AAD/tag/body tampering (optimistic + strict), supersession, shared verification, key snapshots during rotation, the RFC 9110 range parser | nothing (DB-free) |
| `HttpArchiveZip`, `HttpArchiveSessionTest` (`test_http_archive.cpp`) | streamed folder ZIP validated by Python `zipfile` + `unzip -t` (`tests/helpers/zip_check.hpp`; skip without them): UTF-8/dot names, empty file, empty dir, exact length, one member open at a time, integrity failure truncates before the CRC, size drift aborts, zip-slip names, ZIP64 (> 4 GiB member as a sparse file, ~25 s; > 65535 entries), and over a socket: HEAD length without opening members, disconnect, stalled client | nothing |
| `HttpSessionTest` (`test_http_session.cpp`) | socket-level streaming, client disconnect stopping work, stalled/idle deadlines, HEAD framing | nothing |
| `VaultScopeRbacTest` (`test_vault_scope_rbac.cpp`) | the global vault policy read in the vault's scope (own / admin-owned / other): accounts whose self scope grants more than its others' scopes and the reverse, every filesystem action on a file and a directory against the evaluator applied to exactly that scope, then ws `fs.dir.list` / `fs.dir.create` / `fs.entry.delete` / `storage.vault.get`, `vh fs ls`, the access layer (HTTP human/device lanes, `vh fs`) and the accessible list; every seeded role decides as before | test DB env |
| `FsListVisibilityDbTest` (`test_fs_list_visibility.cpp`) | #255: ws `fs.dir.list` leaves out children the caller cannot Lookup (deny overrides on a file, a folder, wildcards reaching in from above, a role listing folders without file preview) and recounts child folder totals and the folder's own size without them; the same names as the readdir filter and `vh fs ls`; super admin and an unrestricted user unchanged (stored totals). DB-free: `GlobPathMatchingTest.Matcher_MayMatchWithin_*` (vl-rbac's `tests/test_glob_path.cpp`) | test DB env |
| `FsMoveAuthzDbTest` (`test_fs_move_authz.cpp`) | #256: ws `fs.entry.move` / `fs.entry.rename` into a folder the caller can't write are `denied` and move nothing (files need Write, folders Touch, a folder's contents each checked at their new path); allowed into a writable folder; a rename within the same folder needs only the source check; a refusal answers before any destination not_found/conflict | test DB env |
| `OpsFsDbTest` (`test_ops_fs.cpp`) | `ops::fs` run for a constructed `Actor` with no ws session (the shape of a linked server's submitted change): mkdir, copy, move (its `operations` row names the account), rename, remove; typed refusals (no actor, no engine, taken name never replaced, missing source or folder, into itself) and the permission inside the op; `commitSealed` from bytes a `SealedWriter` sealed with the vault key (read back through the reader), a name clash refused as `Conflict` (file or folder there, the writer never runs), a replacement only of its base generation (`ContentConflict` once the file moved on or is gone), Write for a new file and Overwrite for a replacement | test DB env |
| `FsEntryVersionsDbTest`, `FsEntryMetadataVersion`, `FsEntryContentVersion` (`test_fs_entry_versions.cpp`) | #257: `content_version` equals the `/download/content` ETag (HEAD, GET, 304) in fs.metadata and fs.dir.list, changes on overwrite and stays across rename/move (an empty file too); `metadata_version` changes on rename and move; the entry id is unchanged across ws rename, ws move, a FUSE rename over another file and a folder move (children included). DB-free: what `metadata_version` covers | test DB env (DB-free cases: nothing) |
| `HttpUploadContentDbTest` (`test_http_upload_content.cpp`) | #258 `PUT /upload/content`: create with If-None-Match (entry + ETag = download ETag, second create 412, empty file, folder in the way 409), replace with If-Match (CAS, stale 412 + current ETag, same id), a write between accept and commit, an open FUSE working copy (before and after accept), 428/411/404/400/405/413 refused before the body, RBAC (reader, Write without Overwrite, no session, share lane), access re-checked at commit, six concurrent creates store one; a 256 MiB body through a real socket session and a 256 MiB `/upload/session` commit with resident memory sampled (< 64 MiB growth); a failed session PUT sent again; an empty session file keeps its name-derived MIME type. Contract: `tools/contracts/test_upload_content_contract.py`. Tier A "Copy And Delete" holds a file open through the mount: 412, then 200 after release | test DB env |
| `ResumableUploadDbTest` (`test_http_upload_resumable.cpp`) | `/upload/sessions` (migration 114): create/status/parts/finish with the committed bytes read back through the normal reader (and the cursor's content hash = BLAKE2b of the backing file), parts out of order and from 4 threads, idempotent duplicates (also after the part is sealed: compared with the sealed file), `part_conflict`/`part_overlap`, header rules (411/400/413), Content-Digest mismatch not recorded, lost ack resent, a "restart" (`Service::forgetForTesting` + `recover`) while receiving and while a commit is pending (202 + `Retry-After` first), expiry (rows, spool, orphan dirs), cancel keeps committed files, 12 GiB and 2^36 − 32 declared sizes with a part at 9 GiB (sparse spool; the 8 GiB cap is gone without writing 8 GiB), 507 with reservations of open sessions, `key_rotated` (part and commit), another user's session 404, reader 403, no session 401, reject/create-only/if_match at create and a target that appears before the commit, access re-checked at commit, a real share link (scope, max_upload_size_bytes, other share session 404, committed as the link creator), 429 per session, 112 MiB in 8 MiB parts, one 256 MiB part over a real socket and its seal with resident memory sampled (< 64 MiB growth). `DISABLED_ResumableBench` (same file): 1 GiB in 64/256 MiB parts vs the legacy lane (part MiB/s, finalize latency); `VH_BENCH_BYTES` overrides the size | test DB env |
| `StorageEngineRegistryTest` (`test_vault_lifecycle_regressions.cpp`) | one engine per vault id after a schema reset reuses ids (the DeviceHttpTest key-export flake on macOS) and after `initStorageEngines` | test DB env |
| `HttpAccessDbTest` (`test_http_access.cpp`) | human preview/download RBAC matrix, no path-existence oracle, D9 (SVG/WebP not Preview), Range/conditional/HEAD, 300 MiB download, folder ZIP of encrypted files (RBAC, HEAD, independent validation, tampered member truncates), text save 428/412/422/413/415/403 + ciphertext-only on disk, PDF paging, hostile size/scale/page, no `/tmp` plaintext residue | test DB env |
| `HttpSharePreviewTest`, `HttpContentDisposition` (`test_http_share_preview.cpp`) | share lanes (Preview vs Download, Content-Disposition), `max_downloads` per logical download (files and folder ZIPs; HEAD never counts), scoped folder ZIP entries | nothing (injected fakes) |
| `PreviewStoreDbTest` (`test_preview_store.cpp`) | `VHDERIV1` round trip (ciphertext only on disk), identity/AAD binding, invalidation by source id and generator version, negative cache TTL, writer limit, LRU eviction, legacy-thumbnail sweep, not charged to quota, purge, one-shot `read` (page count, tamper drops the artifact), index-only `status`, batched `last_accessed`, orphan-file sweep | test DB env |
| `IdentitiesManagerDbTest`, `IdentitiesDetached` (`test_identities_manager.cpp`; `IdentitiesDetached` here is only the ws refusal of a session holding a non-authorizing user, the models' DB-free tests are vl-rbac's) | canonical objects (held pointers see admin updates, memberships, group roles, overrides, role templates), deactivation/deletion tombstones, failed writes, stale reads never win, out-of-band SQL via `reconcile()`, coherent user+group views, concurrent writers/readers, zero DB loads on warm lookups, no password hash in state | test DB env; run under TSan too (below) |
| `DeriveRunnerTest`, `DeriveRunnerExitBeforeReadTest` (Linux), `PreviewConfigTest` (`test_derive_runner.cpp`) | Runner against `vh_fake_derive_helper` (range pulls, caps, timeout, crash, RLIMIT_AS, fd/env hygiene, output still in the pipe when the helper exits), `preview.*` parsing | nothing |
| `PreviewCadHelperTest`, `PreviewMediaHelper`, `PreviewMediaBrowser` | the real helpers via the protocol | skip when the helper isn't built (media also skips without the `ffmpeg` CLI) |
| `KeyRotationSafetyTest` (`test_key_rotation_safety.cpp`) | crash/failure-safe rotation, seam-injected | nothing |
| `SyncConflictsTest`, `SyncConflictBaseline` (`test_sync_conflicts.cpp`), `ConflictParityTest` (`test_ops_parity_conflicts.cpp`) | #187: `ask` records a two-sided conflict once and syncs one-sided changes, converges on its own, keep_local / keep_remote through an in-memory bucket (`tests/helpers/sync_conflict_harness.hpp`: fake controller + real passes run inline), stale refusals, RBAC (no permission, no Overwrite, vault role, admin via vault globals), vault-role and group-role sync permissions through the shared resolver (#189), keep_remote/keep_newest not re-downloading an in-sync file (#190), the `/download/conflict` lane, CLI vs ws for every seeded admin role | test DB env |
| `S3VersionedOpsSigning`, `S3VersionedOpsTest`, `S3ListObjects*`, `S3VersionedFake` (`test_s3_versioned_ops.cpp`) | legacy whole-bucket LIST never partial (#246: a failed page throws, every page parsed); provider-version data plane: version-id encoding (URL = signed query), HEAD/list/copy parsing, delete markers, 200-with-`<Error>`, > 5 GiB copy refusal, metering kinds, protection lock and budgets before sending, PutOutcome; the `VersionedBucket` fake (`tests/helpers/versioned_bucket.hpp`) semantics | nothing |
| `RecoveryVersionsTest` (`test_recovery_versions.cpp`) | local versioning: createFile overwrite and FUSE seal (`WorkingCopies::daemonHooks`) keep decryptable prior generations, deletes (file, folder) keep the last one, rename/copy/key rotation keep none, off path loads the policy once, empty generations skipped, concurrent writers, crash leftover swept, keep_last at capture, max age / quota, snapshot-held blob survives; upstream backlog through the `VersionedBucket` fake: outage → ordered replay (own IV/hash per version, a failed replay holds the upload back), key rotation between generations (encrypted and plaintext upstream), unversioned/propagating/suspended → skipped, smart-cache release, replays in `Planner::estimateS3Cost`, orphaned backlog of a deleted file settled by maintenance (#249: replayed + re-deleted / `orphaned`, live and trashed keys untouched, waits while propagating) | test DB env |
| `VaultRetentionTest` (`test_vault_retention.cpp`) | safe deletion (#162): schedule → restore, purge after the window (injected pass clock), delete now, resumed purge, key tombstone + expiry, S3 key-loss gate, bounded upstream purge (fake controller), shared-bucket guard, path guard | test DB env |

## Device listener and pairing suites

| Suite (file) | Covers | Needs |
|---|---|---|
| `DeviceCryptoVectors`, `DeviceCryptoEncodings`, `DeviceNames`, `DeviceServerIdentity`, `DeviceAuditOrigin` (`test_device_crypto.cpp`) | every docs/pairing.md §8 vector (commitment, SAS, leading-zero code, generator SPKI, rotation message, the spec's signature and one made here), hex/base64, code input, names, certificate re-issue keeps the pin | nothing |
| `DevicePairing` (`test_device_pairing.cpp`) | the in-memory state machine with an injected clock: one window per node, commit-then-reveal, three choices, wrong code denies, expiry, limits | nothing |
| `DeviceListenerTest` (`test_device_listener.cpp`) | real TLS 1.3 against a `Listener` on 127.0.0.1:0 (`tests/helpers/device_client.hpp`): TLS profile (1.2, no cert, P-384 refused), pairing-only → `device_unknown`, the full pairing flow through the Router, revocation, rotation (replays, idempotent retry), RBAC/deactivation/`revokeSessions` on live sessions, sweeper, contract auth levels vs the Router, `DeviceServer` rebinding loopback ↔ every interface | test DB env |
| `DeviceHttpTest` (`test_device_http.cpp`) | S1b over real TLS (`HttpClient` in `device_client.hpp`): download + Range + HEAD as the device's user, another user's device 403, share lane 403, `/auth/session` 404, pairing-only 403, an upload session (create, PUT, finish, read back), a resumable upload (`ResumableUploadOverTls`: device part cap, out-of-order parts, another user's device 404, `?share=1` 403), revocation ending a keep-alive connection; `/mcp` initialize/notification 202/tools/list/tools/call, exclusions (key export, pairing, remote), destructive gate, deadline, transport checks (Origin, version, content type, batches, GET); vault key export/confirm over TLS, refused to a console session and unreachable from `/mcp` | test DB env |
| `VaultKeyCheck`, `VaultKeysDbTest` (`test_vault_keys.cpp`) | key backup (`key-backup.md`): the key-check vectors, `vault.keys.status` (rotation, recovery, missing, deleted vaults), export refused on console/agent and carrying an unfinished rotation's key, confirm (mismatch, rotation in between), CLI ↔ ws verdicts for every seeded admin role; import (`Import*`): restore + read back, wrong/damaged/other-vault/held keys refused, partial sets mid-rotation, a missing retired row, a deleted vault; revision 2: a missing key row over sealed files (no mint, unavailable in status/health, import restores) vs an empty vault (minted), a fresh rotation target accepted on its key check, a cloud vault verified against its smallest upstream object (fake bucket, price refusal, wrong key); revision 3: attested recovery, out-of-range attestation key ids, salvage (mode salvage always confirms as `vault_key_salvage`). The import document's contract model against the import's parser: `ContractModels.VaultKeyImportDocument*` / `VaultKeyAttestationKeyId*` (`contract/models_keys.cpp`, DB-free) | test DB env (the vectors and the contract tests: nothing) |
| `DeviceParityTest` (`test_ops_parity_devices.cpp`) | `vh device` vs ws `device.*`: windows, number matching, list/rename/revoke ownership, remote switch for every seeded admin role (settings written to a private config copy) | test DB env |

## WebAuthn verifier (vl-webauthn)

The verifier's suites (W3C L3 vectors, per-check negatives, strict parsers, recorded Chrome ceremonies, fuzz-corpus
replay) and its libFuzzer targets moved with it to `vaulthalla/webauthn`, whose CI runs them and fuzzes every
change (decision D5). Here the daemon's passkey tests (sign-in, step-up, device approvals) sign with the test-only
authenticator in `tests/unit/webauthn/Fixtures.hpp`. The VHF1 libFuzzer target moved to vl-vaultfmt (#443), so the
server builds none.

## Device approval suites (#361)

| Suite (file) | Covers | Needs |
|---|---|---|
| `DeviceApprovalVectors`, `DeviceApprovalKeys`, `DeviceApprovalRouting`, `DeviceApprovalGrants`, `DeviceApprovalContract` (`test_device_approvals.cpp`) | the payload vector shared with vaulthalla-desktop (`core/test-assets/device/approval-vectors.json`; regenerate or check with `tools/dev/device_approval_vectors.py --write|--check`, which needs Python `cryptography`), the one SPKI encoding, router placement, which grant methods count on a device | nothing |
| `DeviceApprovalsDb` (`test_device_approvals_db.cpp`, db-only) | pairing from a paired device / the console / the CLI, every signature mismatch, console approvals (passkey only), rate limits, key registration, and `ADeviceSessionNeverPromptsForARoutineCommand`: every device-allowed unannotated contract command routed through the daemon's router on a device session must not answer `step_up_required` (a skip list names the few that need a running engine or end the session) | DB |
| `KeyBackupGrantsDb` (`test_key_backup_grants_db.cpp`, db-only) | #362: D1 migration equivalence (every seeded device's no-prompt export set identical before and after, a rotation in the same window exported through the grant, never twice), 129's interim revocation carried over as a revoked grant, grant-scoped vs target-bound exports, create/extend/confirm device.trust targets, revoke without one, the 60/h cap (suspend + notice), every revocation trigger, D4 re-creation (pre-recovery approval key, same vaults only), audit events | DB |
| `FailureCatalog`, `FailureReasons`, `FailureOfS3`, `FailureOfARun`, `FailureStored` (`test_diag_failure.cpp`, DB-free, CI) / `FailureDb` (`test_diag_failure_db.cpp`, db-only) | typed failures: ids only grow, every code has words and its line in `docs/admin/failure-codes.md`; S3 answers, curl codes, errno, libpqxx and nested exceptions by type; what a run takes over from its operations / migration 229, old rows, `sync_state` by role, the finding, failed operations, `vh vault sync runs` | none / DB |

On macOS, run DB suites on a private cluster when another checkout may be testing: `VH_TEST_PG_DIR=$TMPDIR/<name>
VH_TEST_PG_PORT=<port> tools/macos/test-db.sh up` (two runs on one cluster drop each other's schema; agents sharing a
scratchpad must keep the printed exports in a file only they write, or one agent's runs land on the other's cluster). Device tests
never bind 36972 (port 0).

- **ThreadSanitizer** for the identity publication code: `meson setup build-tsan -Db_sanitize=thread
  -Dbuild_unit_tests=true -Db_lundef=false && ninja -C build-tsan core/vh_unit_tests`, then run with ASLR off (TSan
  aborts with "unexpected memory mapping" on this kernel otherwise): `setarch -R ./build-tsan/core/vh_unit_tests
  --gtest_filter='Identities*'`. Never point two DB-backed test processes at one database: each suite drops and
  recreates the test schema (`run_unit.sh -j` gives every shard its own).
- Tests that write identity or role rows with raw SQL must call `identities::manager().reconcile()` afterwards (the
  revision watcher does it in the daemon) or the canonical objects they read keep the old state.
- Helpers that run under `RLIMIT_AS` can't be sanitized: ASan reserves far more address space than the limit allows,
  so a sanitized helper aborts at start ("ReserveShadowMemoryRange failed ... ulimit -v"). Every helper is therefore
  built with `b_sanitize=none` (per-target override, honoured by meson 1.3 and 1.8): `vh_fake_derive_helper` (#224)
  and the real `core/tools/preview-*` helpers with their `vh_helper_common` library (`helper_sanitize` in
  `core/tools/meson.build`). The helper suites (`PreviewCadHelperTest`, `PreviewMediaHelper`,
  `DeriveQueueDbTest.RealCadHelper*`) pass in the sanitized `build-itest` (`make test`). `run_unit.sh` builds the
  `core/vh_unit_test_helpers` alias with the test binary, so the suites never spawn a helper left over from another
  configuration. They skip when a helper isn't built (no OCCT / libav* dev packages, `preview_cad`/`preview_media`
  off) or `ffmpeg` is missing for fixtures. A resident-memory bound (`ResumableUploadDbTest.LargeFiles*`) is skipped
  under ASan, whose quarantine holds freed blocks.
- `bench_http_paths.cpp` holds `DISABLED_HttpBench*` benchmarks (256 MiB download TTFB/throughput/peak RSS, 192 MiB
  folder ZIP HEAD/TTFB/peak RSS, 4 concurrent downloads, 1 MiB range at 200 MiB, HEAD vs GET, 12 MP preview cold/warm, thumbnail generation). Run with
  a release build and the test DB env:
  `./build-o3/core/vh_unit_tests --gtest_also_run_disabled_tests --gtest_filter='DISABLED_HttpBench*'`. The same file
  compiles against the pre-rich-preview tree with `-DVH_BENCH_LEGACY` for like-for-like numbers.
- `DISABLED_ResumableBench` (`test_http_upload_resumable.cpp`): `./build-o3/core/vh_unit_tests --gtest_also_run_disabled_tests
  --gtest_filter='DISABLED_ResumableBench*'` with the test DB env. 2026-10-31, M1 Ultra, Apple SSD (F_FULLFSYNC), 1 GiB,
  two runs: resumable 64 MiB parts 557-776 MiB/s for the parts, finalize 1.29-1.32 s (the sealing cursor's backlog),
  end-to-end 325-393 MiB/s; 256 MiB parts 638-901 MiB/s, finalize 1.6-2.1 s, 278-373 MiB/s; legacy `/upload/session`
  631-1392 MiB/s (plaintext staging, no fsync per chunk), finalize 3.3-3.7 s (synchronous re-encryption), 193-254 MiB/s.
- `tools/dev/bench/vhbench.py` (`seed` / `run` / `compare`, dev VM only) measures what FUSE operations, preview grids,
  PDF pages and imports cost the live daemon as admin and as the non-admin `bench_user`: PG transactions, per-statement
  counts/time/buffers via `pg_stat_statements` (enabled on the dev VM's PostgreSQL 16 by
  `/etc/postgresql/16/main/conf.d/90-pg-stat-statements.conf`, extension created in `vaulthalla`), daemon CPU and
  latency. Swap a package-flag server into the dev install to compare against the apt build.
- Web: `web/tests/e2e/preview.spec.ts` (Playwright) drives plans, image/PDF paging, ranged video/audio, text
  edit/412 conflict, markdown safety, 3D models, the lazy Babylon chunk and preview-only vs download share links
  against a running install behind the reverse proxy (fixtures from `tests/e2e/fixtures/preview/generate.mjs`; see
  `web-client.md`).

## Integration proofs (Tier A, `make itest`, preferred for FUSE / CLI end-to-end)

```bash
make itest                      # = bash bin/tests/run_proof.sh (needs sudo; never touches the dev install)
VH_TEST_CONFIG=default VH_TEST_SEED=0x... bash bin/tests/run_proof.sh --build-dir build
make itest-selftest             # negative controls + fail-closed env checks
```

`core/tests/integrations/main.cpp` (`vh_integration_tests`) runs in-process against a **private** instance: a per-run
database owned by the harness role `vh_harness`, `/tmp/vhh_proof_<run>/` paths, its own FUSE mount. It refuses to
start (exit 78) without a complete private environment (`runtime/TestInstance.hpp`); there is no opt-out. Last results (2026-10-11):
minimal 102/102, default 270/270 (seed 0x8f86ba60a0e5ccba; it caught the admin-role deletion defect fixed in bf56dec3).
- The instance reconciles the protected principals at start, as the daemon does (`seed::reconcileSystemPrincipals`:
  root = uid 0, system = the `vaulthalla` OS user), so its own requests through the mount (mount-staged HTTP uploads,
  `PUT /upload/content`) run as a principal; before, uid 0 mapped to no user there and such staging got EACCES.
- Seeds: `VH_TEST_SEED` (printed in the header, summary and reports); per-test BLAKE2b-64 streams, so a seed
  reproduces the same command lines. `VH_TEST_SEED_THREADS=1` for exact DB-id repro.
- Knobs: `VH_TEST_CONFIG` (minimal|default|medium|large), `VH_TEST_STAGES`, `VH_TEST_NEGATIVE_CONTROL=assertion|oracle`
  (must fail), `VH_TEST_UID_BASE` (default 2100000000; `users.linux_uid` is a signed INTEGER), `VH_TEST_FS_OP_TIMEOUT_MS`.
- Reports: JSON + JUnit in `build-itest/proof-artifacts/<run>/`. A run takes ~7.7 s (binary ~4.9 s, of which ~2.6 s
  tests; wrapper ~0.6 s; template clone 0.07 s vs ~0.5 s of in-binary migrations from empty). Exit non-zero on any failure or zero tests.
- Filesystem probes go through `vh_fs_actor` (`core/tests/helpers/fs_actor.cpp`, built with `-Dintegration_tests=true`):
  posix_spawn'd per uid, JSON lines, per-op deadline, fusectl abort of the run's own mount on a wedge.
- Integration is no longer a meson `test()`.

## Integration engine (Tier B, `tools/harness`)

Out-of-process, against a private daemon instance (`vaulthalla-server` with `VH_TEST_MODE=1`). One engine, two intent
sources: seeded planners and external agents (fake-agent gateway in `vhh/gateway.py`), sharing the operation catalog,
identity broker, guardrails, recorder and judges. Design: `~/VAULTHALLA_INTEGRATION_HARNESS_AUDIT.md`.

```bash
sudo tools/harness/bootstrap.sh                                    # once: venv, vh_harness role, vhh-actor-NN accounts
sudo tools/harness/vhh.sh run --target launch --build build --seed 0x2a --sessions 8 --ops 30 \
     --surfaces ws,fuse --schedule barrier                         # launch, provision pentest-v1, run, tear down
sudo tools/harness/vhh.sh replay --target launch --build build --trace runs/<run>/trace.jsonl --window 15..30
sudo tools/harness/vhh.sh shrink --target launch --build <fault build> --trace ... --predicate oracle --out x.jsonl
sudo tools/harness/vhh.sh regress --build build                    # every tools/harness/regressions/*.jsonl must not reproduce
sudo tools/harness/vhh.sh scenario hang|crash --build build        # daemon stopped/killed with a FUSE op in flight
sudo tools/harness/vhh.sh drill recover --build build [--files 2000] # spec 03 §7 restore drill (#371), fake S3
sudo tools/harness/drill_recover_r2.sh --build build --files 300    # the same drill on live R2 (vh-test-recover-drill)
sudo tools/harness/vhh.sh drill migrate --build build --files 300    # layout migration path_v0 -> opaque_v1 (#373)
sudo tools/harness/vhh.sh drill mirror --build build                 # two writers on one bucket (design/sync/manifest-applier.md)
sudo tools/harness/vhh.sh drill peers --build build                  # two linked servers (design/peers/link.md)
sudo tools/harness/vhh.sh drill opaque --build build [--files 300]   # opaque copies between two linked daemons (#554)
sudo tools/harness/vhh.sh drill packages --build build [--size-mib 4096] # Proxy Mirror: links and gifts through a linked server, nginx in front (design/sharing/proxy-mirror.md)
sudo tools/harness/vhh.sh drill sync --build build [--mb 500]        # live sync progress over a slow line that fails once
sudo tools/harness/drill_recover_r2.sh --drill sync --build build   # the same on live R2 (vh-test-sync-drill)
sudo tools/harness/vhh.sh drill hybrid --build build                 # a hybrid vault: files that leave the disk once an archive has them, daemon killed meanwhile
sudo tools/harness/vhh.sh drill upgrade --from 1.43.0 --build <dir of .debs>  # upgrade rehearsal: real packages, apt, two worlds
tools/harness/vhh.sh world oracle-check                            # RBAC model vs the fixture's 59 expectations
bash tools/dev/verify.sh harness                                   # unit + self tests (CI tooling job)
```

- Every failed run prints a one-line `reproduce with:` command; artifacts hold `trace.jsonl` (redacted), `summary.json`,
  `instance/` (daemon log, target.json, evidence on wedges, sanitizer logs) and `instance.json`.
- Surfaces: `ws` (the console: ws for metadata, HTTP lanes for bytes), `fuse` (vh_fs_actor per actor account),
  `cli_sock` / `cli_bin` (real peer uid via the `vhh-actor-NN` accounts). Admin-side provisioning reuses the pentest
  `Seeder` against the private socket.
- Console writes (#404): the HTTP lane reads the target's entry over the session's ws (`fs.metadata`) first. An
  existing file is replaced with `PUT /upload/content` and `If-Match: <content_version>` (#258); a 412 (changed since
  that read, or open on the mount) is a typed `conflict`, which the judges accept as a lost concurrent write, and a
  404 (removed meanwhile) is retried once as a create. Anything else goes through the create-only `POST
  /upload/session` lane, which refuses an existing target with an untyped 400.
- MFA (#395): admins must sign in with a second factor (#357), and the clients do the real flow, with no daemon bypass.
  The Seeder signs every active fixture user in once and enrolls a TOTP authenticator for each account the daemon
  asks to (`u-admin`). The seed and recovery codes stay in the run's memory (Seeder state, then `IdentityBroker.
  register_totp`), registered with the Redactor. `WsDriver.open` answers `mfa_required` with a computed code, and a
  `step_up_required` refusal (#359) with `auth.stepup.begin`/`.finish` (password plus code), then resends once. One
  `tools/lab/mfa.Totp` per principal hands out each RFC 6238 step once: the daemon's replay guard accepts about three
  sign-ins immediately, then one per 30 s. The live proofs (`VHH_WS_LIVE_BUILD`, `VHH_INTEGRATION_LIVE_BUILD`) enroll
  the same way; `test_ws_driver_live` also runs `tools/lab/vhws.py --totp-file` and a `data.destroy` step-up against
  its private daemon.
- Judges: oracle (RBAC model, revocation grace window), parity (same probe across surfaces), canary, integrity
  (deterministic content), liveness/wedge, unexplained errors, harness faults. Any harness fault, unexplained error,
  daemon death, unclean stop, sanitizer report or zero executed ops fails the run.
- Replay reproduces the op sequence and overlap, not the daemon's internal thread interleavings; use `barrier`,
  `--repeat` and a TSan build for races.
- Fault fixtures (`tools/harness/faults/*.patch`, `build.sh <fault>` builds a throwaway worktree), all caught
  (2026-10-12): libmagic race (`scenario magic`: ASan heap-use-after-free, trace replay 8/10 on the fault build vs
  0/10 fixed; `RACE_ACCEPTANCE.md`), stale revocation (`scenario revoke`: the next request after an unassign is still
  allowed; the documented contract is that CLI/console changes apply to the very next request), ws list without
  RBAC (oracle; shrinks to one op). `vhh regress` keeps all of them (`regressions/*.jsonl`, `*.scenario.json`).
- Restore drill (#371): `vhh/drill.py` + `vhh/fake_s3.py` (stdlib only; runs with system python3 too:
  `sudo PYTHONPATH=tools/harness python3 -m vhh.drill recover --build build`). Three private instances, each with its
  own database, state directory and swtpm (`Instance(own_tpm=True)`: a swtpm on two adjacent loopback ports (TCP
  on purpose: the run directory is outside the stock swtpm AppArmor profile's paths, and the product's managed swtpm
  is on Unix sockets),
  `VH_TPM_TCTI`), driven as the sudo user (the instance's super admin; root is a system-only principal). The fake S3
  logs every request (`content_downloads` = GETs of `o/` beyond 120 bytes) and has a `/__vhh/` side channel
  (snapshot/restore, delete, purge, raw put/get, versioning) for the negative drills. API keys reach the daemons as
  socket frames (`Node.frame`), never argv. Report JSON per run; kits and exports are deleted unless `--keep`.
- Layout migration drill (#373): `vhh/drill_migrate.py` (`vhh drill migrate`, fake S3 with versioning only). One
  private instance with `VH_TEST_NEW_ENCRYPTING_LAYOUT=path_v0` (test mode only: new encrypting vaults on the legacy
  layout) writes a tree, overwrites and deletes (history, a delete marker), then `vh vault migrate-layout` starts while
  a sync pass runs and a writer keeps writing through FUSE; checks the cutover, the bucket-only manifest check, that
  nothing legacy was deleted, the tree (before + the writer's files), the cleanup refused before the waiting period,
  then (cleanup_after moved in the instance's database) complete with no path-named key left. DB-backed unit suite
  `LayoutMigration*` (`test_layout_migration.cpp`: the VersionedBucket fake with `md5Etags`, `lockVersion`,
  `setLegalHold`, `refuseDeletes`, `tamper`, injected faults; crash resume via `RunDeps::afterStep`).
- API-only links (#556): `PeerRouting.*` checks the command list. `PeerLinkDbTest.*` covers TLS pairing, matching trust,
  introductions, hop limits and upgrades. Step 1 of `vhh drill peers` now pairs at low trust, refuses a role and
  upgrades in place before the real vault transfer and mirror checks.
- Keyed mirror retention (#554, `architecture.md` "Keyed mirror retention"): `MirrorRetentionDbTest.*`
  (`test_mirror_retention_db.cpp`; one database, a scripted other server through `mirror::start::setTransportForTesting`,
  the hello feature through `mirror::retention::setSupportedForTesting`, the sweeper given its clock): defaults change
  nothing and a server without the feature is sent nothing; the ask with the offer, a change (the grant re-sent only
  then) and the cancel, the node's report and the date shown on the core; the node's policy (server, mirror, which
  wins), its own keep_removed keeping a removal; the sweeper (zero-length period, the clock moved, held, live, a copy job
  reading it, the first tick); who may and the step-up; CLI and ws with the contract's models. Two daemons: `vhh drill
  peers` step 8b (A's ask told with the offer and a change, B's report on A, B's own keep-removed/0 days/discard keeping
  A's `--remove-copy`, the date on A, B's sweeper removing the copy within a minute, one `mirror.copy.discard` audit).
- Sync progress (`design/sync/progress.md`): `test_sync_progress.cpp` (the registry, the time left; no database),
  `test_sync_status.cpp` (what each account is told, copies, push), `S3MultipartConnections.*Observer*` (progress inside a
  multipart upload). `vhh/drill_sync.py` (`vhh drill sync`, ~1 min) follows a whole round over a WebSocket: a fake bucket
  that is slow for one connection and faster for several, cuts part 5 of the largest file once and refuses one small file
  until told otherwise; the time left is held against what really was left, and the bucket's log must show that watching
  asked it nothing. `drill_recover_r2.sh --drill sync` does the same against live R2 without the faults.
  `python3 -m vhh.drill_sync serve` is the slow bucket alone, for Desktop's `LiveSyncProgressTests`.
- Upgrade rehearsal: `vhh/drill_upgrade.py` + `vhh/upgrade/` (`vhh drill upgrade`); see [below](#upgrade-rehearsal).
- Opaque copy drill (#554, `opaque-mirror.md`): `vhh/drill_opaque.py` (`vhh drill opaque`, ~2 min, 300 files; `--files`
  only lowers it). Three private instances with their own database and swtpm, A and B on device listeners, linked by
  the real pairing (helpers imported from `drill_peers.py`), C never linked; their debug sync log goes to the console
  (`artifacts/daemon.log`, flushed per line; the file log is flushed only at warnings). Steps: link; A's local vault
  (300 small files in five folders, an empty one, 3 MiB) with a `vh-recovery` kit enrolled and pinned; offer
  (`--retention 2`), B's pending row with its boundary, accept, both linked; the publisher service delivers with no
  manual sync, B holds exactly the objects A's head names and no plaintext (file and folder names and a content marker
  grepped in B's backing store, `pg_dump` and logs; A's dump is the positive control), B refuses `vh fs ls|get` and
  `vh vault delete` with exit 77 `opaque_vault` and a share link at the database backstop; lane requests and
  connections from A's `Object lane to server` debug line; adds, overwrite, rename, deletes as new generations, old
  objects deleted on B past retention; B killed with a change pending (behind for a transport reason, current again,
  `replay check on link-up` logged before the next lane line); B rolled back with B stopped (its opaque vault directory
  copied back and its `opaque_object` / `opaque_manifest_generation` rows restored by `COPY`, `opaque_vault.head_generation`
  set back) gives `host_chain_rolled_back`, nothing sent, the `vh health` finding, a manual sync still failed; end
  `--remove-copy` and offer again; B's dump recovered on C with the kit (canonical, tree by content hash); A's vault
  deleted `--keep-copies --now`, the link linked without a vault, recovered `--from-copy` as a salvage (same server);
  B's `vh mirror opaque remove` (host_removed, `opaque_copy_removed`); retention (11b, #554): two small vaults offered
  and published, B's `retain-default <A> --days 30 --at-end discard` and one copy held per copy (`retain --at-end
  hold`), A's `retain --ask 7` told and B's report (30 days, discard) shown on A, then `--ask off` told (a holder can't
  shorten an owner's ask, so the zero-length step below needs it off), both ended `--keep-copy`: the date
  (close + 30 days) in B's `vault opaque info`, on A's row and in A's orphan listing of B (accept-all on for it), none
  for the held copy; then that copy's own `--days 0` and B's sweeper discards it within a minute (row `removed`
  `retention_expired`, one `opaque.copy.discard` audit) while the held one stays (removed after); a fresh copy, then
  `vh peer unlink`; that kept copy is an orphan: D (a fourth instance with a device listener, paired with B) gets `opaque_orphans_not_shared` from
  `vh mirror opaque orphans` until B runs `vh mirror accept-all <D> on`, then sees the eight facts (`kit_claimable`
  true) and a null `discard_at`; a claim with another vault's key export (`--from-orphan`) is `opaque_claim_refused` with no
  `opaque.claim.granted` in B's `audit_event` and B's copy unchanged; a wrong kit (another `vh-recovery` seed pinned to
  the same vault) is `opaque_claim_kit_mismatch` with an `opaque.claim.envelopes` audit on B and no grant or new
  refusal; the kit alone restores A's tree by content hash on D (the claim token from its claim envelope; retried with
  `--salvage` if asked), B's copy unchanged and closed, one grant audited; D deletes that vault and claims again with
  the kit alone and `--keep-copy` (canonical: step 12 pins the kit again to the vault as step 10 left it, once its
  salvage pass has re-sealed every file under one key version): D's tree by content hash, B's copy open, owned by D,
  one host row linked to D's link uid, B's old row `removed` (rebound); a file changed on D reaches B as the next
  generation with D's `objects_sent` small and equal to the new object ids on B; D ends it `--keep-copy` and B holds an
  orphan again; then B claims
  that kept copy with the kit (`vh vault recover --from-held`): B's vault equals D's tree (A's with D's change) by content hash, the opaque
  copy's rows and directory gone, its row `removed` (claimed). Not covered:
  share links through the console (no CLI: the backstop stands in), a probe of B's lane with A's key after the unlink
  (the listener refuses a revoked key before the lane; the drill checks A's recovery is refused and B's copy closed),
  a busy host during a dump, key rotation (the verifier re-sent after one is covered by
  `OpaquePublisherDbTest.AKeyRotationIsPublishedOnceThoughNothingIsJournaled`), more than one copy of a vault, a vault
  with an encrypted upstream, the claim's cool-down and idle expiry (unit tests with an injected clock).
- Remote attach (design/storage/attach-remote.md): DB-backed unit suite `RemoteAttach*` (`test_remote_attach.cpp`):
  a local vault, an API key row and a `VersionedBucket` handed to the engine through
  `vault::remote::setControllerFactoryForTesting`; `RunDeps` seams for the pass lease, the price preflight, the engine
  swap (`reloadEngine` + `setS3ControllerForTesting`) and the first pass (`runSyncPass` inline); crash resume via
  `RunDeps::afterStep` (prepared, item:<id>, uploaded, pass:<n>, listed, sampled, published, verified, cutover,
  swapped). An R2 key (`S3Provider::CloudflareR2`) selects the unversioned path. Not covered: Tier B (attach while
  FUSE and the console write), the restore drill after an attach, live buckets.
- Remote detach: DB-backed unit suite `RemoteDetach*` (`test_remote_detach.cpp`): each test attaches a real local
  vault to a `VersionedBucket` first, drops backing files to make files remote-only, and detaches with
  `detach::RunDeps` (the test's `sync::Controller` lease, `reloadEngine` as the swap); crash resume via `afterStep`
  (prepared, item:<id>, pass:<n>, hydrated, checked, cutover, swapped); the bucket's version snapshot must be
  unchanged. Not covered: Tier B (detach while FUSE writes), live buckets.
- Remote access gate: DB-backed `RemoteAccess*` (`test_remote_access.cpp`): `makeCloudVault` vaults, the daemon's
  own pass (`(*std::make_shared<sync::Cloud>(engine))()`) for the skip and the event, `runSyncPass` for the regular
  passes, `VersionedBucket::counters()` to prove no request reached the bucket. The fake meters through
  `Controller::recordRequest`, so the controller backstop is exercised too.
- Lessons: the engine never touches the mount itself (a `Path.resolve()` blocked it in D state under a stopped
  daemon); `Instance.watchdog()` aborts the run's own FUSE connection past a hard deadline.
- Never point mutating commands at vh-storage: targets are validated (a live `VH_TEST_MODE=1` daemon serving a
  `vh_harness_*` database), anything else fails closed.

## Authorized PentAGI fixture (2026-10-20)

The separate, operator-authorized network pentest targets HTTPS `/ws`, `/ws/share`, uploads/downloads on
`vh-local.cooperhlarson.com` only. The installed host is **not** a private harness instance; do not bypass Tier B's
target guard to run its mutating engine on vh-storage. Provision/verify through `tools/lab/pentest` instead.

- Published handoff: `vh-storage:/srv/vaulthalla-pentest`; secrets and recovered seed state stay root-only under
  `/srv/vaulthalla-pentest-private`. The Python tools, exact exported `usage.json` and private venv are under
  `/opt/vaulthalla-pentest-tools`. The target remains the released apt package (`1.15.0-1`).
- Current proof: 84/84 live checks, including all 59 oracle expectations, actual disposable uploads/overwrites/deletes,
  share isolation/expiry/revocation, inactive login, 14 plaintext hashes (bytes never logged), and exact
  `meta.contract.get` parity with `vh_usage --json`. Errors/404/5xx no longer masquerade as permission denials.
- `publish.py` copies the sanitized report and contract, excludes the checksum file itself on every publication,
  and rejects known passwords/share tokens/canary plaintext in public files. Build time is unknown (`null`) unless
  supplied independently; fixture creation time is not binary build time.
- `readiness.py <published-dir> --build-version 1.15.0` is offline and never opens credentials. It requires complete
  checksums, a matching build/contract, fresh verification (24 hours), and restore evidence or an explicit operator
  waiver. `--snapshot-id` alone never claims a successful restore. Snapshot `ready-state-2` was supplied by Cooper;
  restore testing was explicitly waived because all data on vh-storage is disposable. Do not describe it as tested.
- PentAGI has an enabled `pentagi-assessment.service`: static-address worker/scraper firewall rules are installed
  before containers start; the guard fails closed on topology changes. 13 isolation checks pass. Offline browser/WS
  wheels and `scripts/prepare-worker.py <flow-id>` provision an existing worker without copying credentials. The
  sanitized handoff is at `pentagi:/home/coop/pentagi/assessment/fixtures/current`. Campaigns are not auto-launched.
  The management UI is exposed on the explicitly authorized LAN address `https://10.10.10.33:8443` plus loopback;
  it uses a local certificate with matching IP/DNS SANs. Existing login credentials are unchanged. Worker access
  to this management endpoint remains blocked. The eleven April flows were labeled as previous sessions. Flow 12
  is now `Vaulthalla A1 — ready to start`: its public fixture/tools and private 0600 carol/dave/eve credentials are
  installed; `/work/pentest_client.py` authenticates internally and emits sanitized responses or hashes. Positive
  download and negative list controls pass from the worker. No model-driven attack campaign has started, and no
  flow contents were deleted. This remains the legacy external fixture, **not** native integration-fixture
  provisioning: the native provisioner still reuses the external Seeder and its agent gateway refuses external
  targets. Do not describe this engagement as migrated to native fixtures.

The workstation's separate `/Users/cooper/dev/pentagi-vaulthalla` workspace holds the attacker scripts and runbook.
Refresh live proof before launching if it is stale; such verification mutates only disposable probe resources and
authentication/audit state, and still needs authorization under `/lab` for a new conversation.

## Production-style mount dogfooding (`/mnt/vaulthalla`)

Only use this when the prod mount is specifically what's under test. `make dev` (a working-tree install; `bin/vh/install.sh` installs
the *apt* package, not your checkout) → `id -nG | grep -qw vaulthalla` → `vh setup assign-admin`. If the
`vaulthalla` group was created after your shell started, CLI failures are environmental; start a new login.
Dev mode requires both `VH_BUILD_MODE=dev` and the gitignored `enable_dev_mode` sentinel (`bin/lib/dev_mode.sh`).

## Other harnesses

- `tools/smoke/s3_gateway_{e2e,merge_ready,scoped_budget_smoke}.sh`: S3 gateway smoke runs against a live install.
- `tools/smoke/s3_gateway_list_paging.py`: read-only boto3 paginator check of one gateway bucket (byte order, no
  repeated token, v1 = v2 = StartAfter paging, Delimiter=/ fold); endpoint and credentials from the environment. Also
  run by `S3GatewayDbTest.Boto3PaginatorsListABucketLargerThanOnePage` against an in-process gateway (no install).
  Listing order only differs from byte order on a non-C cluster: dev (en_US.UTF-8) shows it, the macOS test cluster
  (`--locale=C`) can't.
- `tools/smoke/s3_gateway_bucket_subresources.py`: read-only boto3 check of one bucket's configuration answers
  (location, versioning, lifecycle, policy, ListObjectVersions); run by
  `S3GatewayDbTest.Boto3HearsS3sAnswersForBucketConfiguration`.
- `tools/dev/live-console/` (its `README.md` has the order): a private test-mode daemon, the built console behind Caddy and a fake S3 with
  faults that change while it runs, scripts that make trouble on purpose (refused and overloaded buckets, a reached request limit, a daemon
  killed during an upload, failing operations) and `walk.mjs`, which signs in and photographs the pages. By hand, never CI.
- `tools/e2e/{load_env.sh,provision_e2e_user.sh}` + `web/tests/e2e` (Playwright). MFA (#405): the e2e account is an
  admin, so provisioning gives it a TOTP factor before any worker starts (`tools/e2e/enroll_totp.py`: the real ws
  sign-in through `tools/lab/mfa.py`, the seed in `$RESULT_DIR/totp-<user>.json`, 0600, exported as
  `VAULTHALLA_E2E_TOTP_FILE`; `VAULTHALLA_E2E_PYTHON` names an interpreter with `websockets`, `VAULTHALLA_E2E_WS_URL`
  the daemon's ws when the default from the console settings is wrong). `helpers/totp.ts` `withTotpCode` spends one
  step at a time under a lock beside that file (the daemon refuses a step at or below the last it accepted, so codes
  must reach it in order across workers; one shared factor gives about three sign-ins at once, then one per 30 s, so
  queued callers extend their timeout). `armStepUp(page)` (each spec's `beforeEach`; a locator handler, so only before
  actions and assertions) and `settleStepUp(page, wait)` (a step that ends in a wait, e.g. `deleteVault`: every vault
  deletion is its own `data.destroy` step-up) answer the Step-up dialog (#359) with the password and a code. No
  daemon bypass. Run it the documented way (production build behind the reverse proxy): under `next dev` there is no
  `/upload` route and the ws budget doubles.
- Playwright projects (#414): `chromium` runs every spec but `mfa.spec.ts`; `passkeys` runs `mfa.spec.ts` alone after
  it (`dependencies`, so it is skipped when a `chromium` test fails). Every `/login` load in Chromium spends one of the
  daemon's 30 `auth.passkey.options`/`login` per client address per minute (the passkey autofill), and all workers
  share 127.0.0.1, so the passkey tests must not overlap other specs. The limit is never raised for tests. Run mfa
  alone with `--project=passkeys --no-deps`.
- Full suite on the dev box (how #413/#414 ran it; 49 tests, 9 skip by design: lab-first-run and the live idle
  timeout): a private `VH_TEST_MODE=1` daemon (as `~/work/vh-instance.sh` does: own DB named `*test*`, own run dir,
  stopped by exact pid, DB dropped after) whose config sets `auth.webauthn: {rp_id: localhost, origins:
  ["http://localhost:<proxy>"]}` and `auth.mfa.step_up_ttl_seconds: 60`, MFA policy left at the default; `pnpm build`
  with no `NEXT_PUBLIC_VAULTHALLA_WS_ORIGIN` and `next start`; a scratch Caddy on `http://localhost:<proxy>` routing
  `/ws` and `/preview* /download* /upload*` to the daemon and the rest to Next (WebAuthn refuses IP origins).
  `web/public/icons` is not in git: copy it from a checkout that has it. Env: `VAULTHALLA_E2E_BASE_URL=http://localhost:<proxy>`,
  `VAULTHALLA_E2E_NO_WEB_SERVER=1`, `VH_BIN` and `VAULTHALLA_E2E_MFA_VH` = a `vh` wrapper for the daemon's super admin,
  `VAULTHALLA_E2E_PYTHON` (with `websockets`), `VAULTHALLA_E2E_WS_URL=ws://localhost:<proxy>/ws`. console.spec needs
  the e2e account to be a super admin, which `vh user create` cannot make: `VH_BUILD_MODE=test` plus
  `VH_PATH_TO_CONFIG` = a file whose `database:` names the private DB (`host: localhost`, a `*test*` name and user)
  makes `provision_e2e_user.sh` seed it there with `sudo -u postgres psql` (`VAULTHALLA_E2E_ALLOW_LOCAL_DEV_DB_SEED=1`
  skips the name checks but still needs that name; before #414 it seeded nothing and reported success).
- `tools/macos/{install_acceptance,storage_smoke}.py` sign the admin in through `tools/macos/session.py` (password, TOTP,
  first enrollment, step-up with one resend). install_acceptance keeps the authenticator in `admin-totp.json` next to
  `--state` (`--totp-file`), storage_smoke in memory. Offline tests: `tools/macos/tests` (a scripted daemon behind the
  real `Ws`; `verify.sh packaging`). `tools/lab/pentest/client.py` imports `websockets` lazily so they run without it.
- `tools/dev/share_preview_smoke.mjs`: public share preview smoke.
- The remote gateway smoke (`s3_gateway_scoped_budget_smoke.sh`, needs a running install) has no upstream knobs: it
  creates the fixed test bucket `vh-test-gateway-smoke` with `build/core/vh_live_bucket` (the guarded helper; a
  leftover of a crashed run is emptied and deleted first), registers `VH_R2_ADMIN_*` as the daemon's upstream API key,
  and deletes the bucket in its EXIT trap after the gateway bucket and key are gone (the tool then checks HeadBucket).
  `vh_live_bucket` refuses every name but the fixed ones. Real R2 dogfooding otherwise: only in a bucket you create
  and delete yourself.

- The RBAC rules', identity models' and resolver cores' suites live in vl-rbac with the code: its
  `FsPolicyDecision`, `FsPolicyLookup`, `GlobPathMatchingTest`, `RbacResolverCores`, `RolePermissions`, `IdentitiesDetached`,
  `IdentitiesHost` and `CApi` suites (`tests/`, DB-free). What needs the daemon stays here: `test_timestamp_encoding.cpp`
  (`RolePermissions.TimestampCodecMatchesTheDatabaseEncoding`: vl-rbac's timestamp codec against `db::encoding`;
  `DbTimestampEncoding.*`) and the ws refusal in `test_identities_manager.cpp`. `tools/contracts/test_rbac_library_contract.py`
  pins the wrap and keeps the library's paths out of `core/`.
- VHF1 (#365) and the manifest's format suites live in vl-vaultfmt with the code (#443): its `Vhf1*`, `ManifestVectors`,
  `ManifestDocument`, `ManifestPartition`, `ManifestReconcile*`, `ObjectKeys`, `VaultfmtCApi` suites and the
  interleavings on its in-memory store (`<test>/Memory`) read its copy of the vectors; its `tests/vectors_contract.py`
  holds them to every section and error code, and its CI builds and runs the `fuzz_vhf1` libFuzzer target. Here,
  `tools/contracts/test_vhf1_vectors_contract.py` runs `vh_crypto_vectors.py --check` (needs python3-cryptography, in
  the CI image) and `VaultfmtVectors` (`test_vaultfmt_vectors.cpp`) requires the library's copy identical to
  `design/encryption/vectors/` and opens vectors through the linked library, as `KeykitVectors` does for vl-keykit.
- Manifest v2 (#368): `ManifestPublish*`, `ManifestChain*`, `ManifestContent*`, `ManifestReplay*`, `ManifestStore*`,
  `ManifestBaseCopy` (`test_manifest.cpp`, DB-free, CI) run the library's protocol on the versioned fake bucket
  through the production `storage::s3::ManifestStore`. `ManifestDbTest.*` (`test_manifest_db.cpp`,
  db-only) compares DB → collect → publish → load → a scratch schema with an independent SQL projection of the live
  tables, and covers `remote_manifest_state`, the refused-root alert and the opaque_v1 `CloudEngine` path.
- The format library (#443): `tools/contracts/test_format_library_contract.py` (`verify.sh packaging`) fails when the
  wrap or its tarball drift, an in-tree copy of the moved code returns, or any server file uses an old include path or
  namespace (`crypto/vhf1`, `sync/manifest`, `storage/ObjectKeys`, `object_keys::`). The store doubles are the
  library's `<vl/vaultfmt/testing/{memory_store,hooked_store}.hpp>`; `ManifestVersionLogInterleavings`,
  `ManifestVersionLogFaults` and `ManifestVersionLogBrokenOrder` (`test_manifest_interleavings.cpp`) run here as
  `<test>/HttpFake` (the versioned fake behind `storage::s3::ManifestStore`) and in vl-vaultfmt as `<test>/Memory`.
- version_log publish (spec 06 §5, §8.1-8.2): `ManifestPublishVersionLog*` / `ManifestChainVersionLog*`
  (`test_manifest.cpp`, DB-free) on a Reject501 fake (plain PUTs, one LIST more than conditional, loser deletes and
  merges, repair, GC of every version, janitor, lost reply, 5xx before commit, failed delete, writers and mode,
  listing lag, settle-window order violation, rollback/fork/gap, a lifecycle-expired head). The fake's knobs
  `listingLag(s)`, `orderBy(Start)` + `holdPut(key)` (per thread), `expireNoncurrent(prefix, days)` break A3, A4, A6.
  `backblaze()` is Backblaze as measured live on 2026-11-16 (Reject501, versions ordered by upload start), the default
  of every version_log suite; `loseNextPut(key)` / `land(key)` a lost-reply root PUT that completes later at its start;
  `lastPutTimeout(key)` the deadline a buffer PUT carried. `ManifestApplyDb.AnOwnRootLandingBelowTheRecordedOne*` and
  `S3BufferPutDeadline.*` (test_s3_data_path_wire.cpp: real curl, a listener that never answers) cover the late root
  and the root PUT's 60 s deadline. Several writers on version_log are refused in production; the interleaving suite
  studies them with `PublishOptions::version_log_writers` raised.
  `<vl/vaultfmt/testing/hooked_store.hpp>` (`HookedStore`) wraps any `ObjectStore` with before/after hooks: a version landed
  mid-publish, the scheduler's parking. `ManifestVersionLog*` (`test_manifest_interleavings.cpp`, DB-free, ~35 s):
  actors on threads parked at every root PUT, ListObjectVersions and DELETE (other requests ride in the slot; the
  file header argues why that bound is sound), exhaustive DFS for 2 writers + reader (800 runs) and root-PUT-level 3
  writers, 200 seeded 3-writer + reader schedules, crash before/after every step with restart from the "database"
  only, lost replies / 5xx / failed deletes at every step, listing lag and start ordering (I3 or a refusal). A crash
  restart may revert another writer's change its database lacks (spec 06 §5.5; counted, expected only there).
- Bucket write capability (spec 06 §7, `test_bucket_capability.cpp`): `BucketProbe.*` (DB-free, every verdict row on
  the versioned fake: `conditionalPuts` Supported/Reject501/Ignore, `ignoreGetIfMatch`, versioning modes, the opaque
  request rules, refused cleanup, a failed probe) and `BucketCapabilityDbTest.*` (db: stored verdict, bucket change,
  the path_v0 index on a Reject501 bucket (regression), an opaque_v1 vault publishing on a version_log bucket with
  exact request counts and a restart, its stall and health entry on an insufficient one, a conditional bucket that
  starts refusing, lazy probing, envelopes, create on version_log / refusal on insufficient). `VaultRecoverDb.
  OnABackblazeLike*` restores over a bucket with a losing sibling and a marker above the head, publishes, rotates and
  enrolls there. `ManifestStore.*` and `ManifestPublish.*Refuses*|*RejectsConditions*` (`test_manifest.cpp`) cover
  the Store seam; CLI ↔ ws:
  `VaultStorageParityTest.*` (`test_ops_parity_vault_storage.cpp`, db-only); attach-remote CLI ↔ ws:
  `VaultRemoteParityTest.*` (`test_ops_parity_vault_remote.cpp`, db-only; attach, detach, abort). Several buckets, from
  the commands down to ordinary passes, removal, and recovery from each bucket alone: `VaultBuckets*`
  (`test_vault_buckets.cpp`); their key rotation: `VaultRotationTest.*` (`test_vault_rotation.cpp`); what may leave the
  server's disk, one test per rule, what every job does with a freed file, and the background jobs that keep and free: `LocalSpaceTest.*`
  (`test_local_space.cpp`), and for hybrid vaults `HybridVaultTest.*` (`test_hybrid_vaults.cpp`: no pass
  sends, deletes or fetches a freed file, a vanished object, a crash at each step and a restart); both on the fixture
  `tests/helpers/local_space.hpp` (`VersionedBucket::blockHeads` and `blockBodies` hold a request until it is released or
  cancelled). All use
  `tests/helpers/vault_buckets.hpp` (`Fixture::engine()` puts the fake buckets behind the storage manager's engine again
  after an engine swap); the engine and sync: `SyncRemotesDb.*`.
- opaque_v1 data plane (#369, `test_opaque_layout.cpp`): `OpaqueObjectKeys.*`, `OpaqueRequestPolicy.*` and
  `OpaqueMultipart.*` are DB-free (the 60 GiB object is a sparse file behind a part-counting controller: ~20 s);
  `OpaqueLayoutTest.*` (db) makes a vault opaque_v1 before it holds anything (test mode; `UPDATE s3 SET
  storage_layout` + the engine's in-memory layout, then `setS3ControllerForTesting`, which applies the request
  policy) and runs real passes over the versioned fake bucket, whose `requests()` records every request as sent
  (key or prefix, copy destination / version id / part, metadata, headers) after running `enforceRequestPolicy`
  like the network paths. `OpaqueRequestAudit` (with an enrolled recovery recipient: its envelopes go to the same
  bucket through `vault::envelopes::setStoreFactoryForTesting`) walks create, overwrite, backlog replay, rename, move,
  copy, rotation, provider restore and delete and checks every request and every stored byte for names; `OpaqueObjectCount`,
  `OpaqueRenameCostsNothing` (1,000-file folder) and `OpaqueRequestCountsMatchSpec01Section5` count requests per
  operation. Live: `LiveR2.OpaqueObjectsCarryNoMetadataAndCostWhatSpec01Says` (o/ objects at the run bucket's
  root, deleted by the test and again by the bucket's deletion).
- Recovery recipients (#370): the codecs' vector suites live in vl-keykit; here `KeykitVectors`
  (`test_keykit_vectors.cpp`, DB-free) requires its `vectors/` to equal `design/encryption/vectors/` byte for byte and
  runs a KEV1 and a seed vector through the linked library. `RecoveryRecipient.*`,
  `RecoveryRequirement.*`, `RecoveryNoSilentCustody.*`, `KeysImportFromKit.*`, `VaultKeyExportProvenance.*`
  (`test_recovery_recipients.cpp`, db-only) run on S3 vaults whose bucket is an in-memory `ObjectStore`
  (`vault::envelopes::setStoreFactoryForTesting`, which also records which vault asked for a bucket);
  `SqlDeployerHistoryDb.RecoveryRecipientsMigrationIsAdditiveIdempotentAndCustomerOnly` (migration 127).
  `recovery_tool` (meson, `core/tests/cli/test_recovery_tool.py`) runs the real `vh-recovery` in a temp dir.
- The account recovery key (`design/cloud/key-manager.md`): `KeykitVectors.TheAccountKeyChainVectorsVerifyThroughTheLinkedLibrary`
  runs vl-keykit's `vhc.json` chain vectors (DB-free). `AccountKeyPin.*`, `AccountKeyRotation.*`,
  `AccountKeyRecipient.*`, `AccountPolicy.*`, `LocalVaultEnvelopes.*` (in `test_recovery_recipients.cpp`'s shared
  schema, db-only) run against a fake cloud over the http seam that serves `GET /v1/keys/account` in the cloud's
  as-built shape, with statements and policies signed by vl-keykit in the test (`AccountKeyHistory`). Their
  `reset()` removes every account-managed grant, pin and link, since the suites share one database.

## Known test gaps

- Copying a cloud file with no local copy (hydrate-then-copy in `Filesystem::copy`) has no test: `FsCopyDbTest`
  covers local vaults, and the cloud fakes in `test_cloud_remote_read.cpp` are DB-free.
- DB-backed suites share the process-wide `runtime::Deps` (fs cache, storage engines) across schema resets, so ids
  reused by a later suite can hit an earlier suite's cached entries. `FsCopyDbTest` installs a fresh cache and reloads
  engines in `SetUpTestSuite`; copy that if a suite drives ws handlers that reach the sync controller.

- Web has no unit runner (`pnpm test` is typecheck + lint only).
- Stats: `StatsAccessTest` covers who may read stats, the overview payload contract and that 24 h trends come from the
  rollups; there are still no seeded DB tests for the other stats rollups or share stats. No operator-email dedupe, digest scheduler, or security-enqueue tests.
- DB loss/reconnect and pool exhaustion: `DBPoolReconnectTest` (`test_db_pool_reconnect.cpp`) kills pool backends
  with `pg_terminate_backend` (never restart the shared system PostgreSQL). Its unreachable-DB case needs a
  non-superuser test role that owns its DB, and skips otherwise. A burner DB works:
  `sudo -u postgres createdb -O <role> claude_burner_*`, then drop both afterwards.
- The full `vh_unit_tests` binary against a real DB runs about 230s (S3CostSafety plus S3GatewayDb take about 185s),
  so `meson test` hits its 120s timeout. Run `./build/core/vh_unit_tests` directly for the DB-backed run.

## Live provider tests (`LiveR2.*`, `LiveB2.*`, `LivePair.*`, opt-in, never CI)

Two hard rules, enforced by `tests/helpers/live_bucket.hpp` (the only way a test reaches a real provider):

1. **Names.** Every bucket a test creates is named `vh-test-<host>-<pid>-<run start>` (`kRunBucketPattern`); tooling
   has exactly one fixed name, `vh-test-gateway-smoke` (`fixedTestBuckets()`, managed by `vh_live_bucket`). The
   helper's `GuardedAdmin` refuses to create, delete, empty, inspect or reconfigure any other bucket, and
   `GuardedEvents` any other bucket or queue, before anything is sent. Every production bucket is unreachable by
   construction.
2. **Cleanup.** Every bucket a test creates is emptied (objects, unfinished multipart uploads; R2 has no versions) and
   deleted after the run, also when tests fail, and the run fails unless HeadBucket then says it is gone. Before
   creating its bucket a run sweeps orphans: buckets matching `kRunBucketPattern` whose run started more than 6 h ago,
   nothing else.

- **Opt-in only:** live tests run only with `VH_LIVE_TESTS=1`, whatever credentials are in the environment. `meson test`,
  `verify.sh`, `make test` and CI never set it, so agents running the unit suite never reach R2. Credential: the R2
  admin key `VH_R2_ADMIN_{ACCESS_KEY,SECRET_KEY,ENDPOINT,REGION}` in the gitignored repo-root `.bashrc` (Mac and dev;
  only the Mac's also has the B2 key: pass it to a run on dev on stdin). Source only those lines and never print them. The R2 event test also needs `VH_CF_API_TOKEN`
  (a Cloudflare API token with Queues: Edit and Workers R2 Storage: Edit) and skips without it; the account id comes
  from the R2 endpoint host, so nothing else is configured. Its queue is named like the run bucket (plus
  `<queue>-dlq`). Teardown removes the bucket's rules by id, then both queues BY NAME (`QueueAdmin`, retried while the
  Queues listing lags; never via the `ChannelRef`, since `ensureChannel`/`subscribe` can fail after creating them),
  and the run's environment repeats both before deleting the bucket. The orphan sweep also removes test queues of
  runs older than 6 h. The test uploads a fresh object every 15 s until an event arrives and retries pulls answering
  405/5xx (R2 facts: upstream-control-plane.md). AWS has no live tests.
  The old shared-bucket keys and their variables were revoked and removed, as were `VH_LIVE_UPSTREAM` and
  `VH_R2_EVENTS_*`.
- **One bucket per run:** `RunBucket` creates it with the real adapter on the first live test; the global test
  environment (`RunBucketEnvironment`) deletes it after the last. Each test works under its own `<Suite>.<Test>/`
  prefix, which `TearDown` empties and checks empty.
- **Suite** (`test_live_r2.cpp`, `LiveR2.*`): `TheRunBucketCameFromTheAdapter` (exists, listed, a second CreateBucket
  is a non-destructive 409, versioning refused without a request), `DataPlaneRoundTrip` (put with metadata and a
  unicode key, get, ranged get, head, paged list, delete, multipart complete and abort),
  `CleanupRemovesObjectsAndOpenUploads`, `EventNotificationsOnTheRunBucket` (queue named like the bucket, rule on the
  test's prefix; rule and queue removed even on failure), `LayoutMigrationPrimitives` (#373: the strict listing's
  fields, a re-sealed object's ETag equals `vault::layout::s3EtagOf` for single and multipart PUTs so R2 needs no
  read-back, and an opaque_v1 controller reaches a legacy key only for the cleanup's HEAD/DELETE). Everything else stays with the fakes: bucket admin and
  events through the real adapters over the `curl::http` transport seam (`UpstreamProviderTest`), the admin and event
  fakes (`UpstreamOps*`, `UpstreamEvent*`, `UpstreamParity*`, `RecoveryPolicyTest`), recovery (`RecoverySmartCacheTest`,
  `RecoveryProviderTest`), listing edge cases (`S3ListObjects*`, `S3VersionedOps*`).
- **Backblaze B2** (`test_live_b2.cpp`, `LiveB2.*`; spec 06 §8.3): credential `VH_B2_TEST_KEY_ID` /
  `VH_B2_TEST_APP_KEY` (an account-wide application key: buckets created and deleted, files listed, written,
  deleted); the S3 endpoint and region come from `b2_authorize_account` (`apiInfo.storageApi.s3ApiUrl`). The run
  bucket is created through the product's `B2Admin` behind `GuardedAdmin` (`guardedB2Admin`, S3-compatible
  CreateBucket); `GuardedB2` (same helper) drives B2's native API for the orphan sweep and the cleanup
  (`b2_list_buckets`, `b2_list_file_versions`, `b2_delete_file_version`, `b2_cancel_large_file`, `b2_delete_bucket`),
  name-checked before any request; `RunB2Bucket` sweeps orphans, creates one `vh-test-<host>-<pid>-<start>` bucket and
  `RunB2BucketEnvironment` deletes every version and the bucket after the last test, also on failure.
  `TheAdminAdapterAdministersTheRunBucket` (2026-11-23): the real `B2Admin` lists the account, heads a present and
  an absent test name, gets the collision code for the run bucket's own name, inspects it (versioning, object lock),
  lists both versions of an overwritten key and probes. **Passes live** (us-west-004, 2026-11-23, Mac). One
  consolidated manifest test, `TheManifestPublishesAsVersionsOfItsRoot` (probe says version_log; four publishes through the
  real `storage::s3::ManifestStore` with their request counts; a blind reload; a sibling landed after our PUT and repaired; GC of every
  version of a collected segment; an envelope written and read back). `LiveB2Guard.*` runs in CI. **Passes live**
  (us-west-004, 2026-11-14, on the code as pushed; a first run on 2026-11-12 failed on one wrong test assertion: GC
  reports keys, not sids). Run: `(eval "$(grep -E '^export VH_B2_TEST_' .bashrc)"; VH_LIVE_TESTS=1 build/core/vh_unit_tests
  --gtest_filter='LiveB2*')`.
- **A vault in two buckets** (`test_live_pair.cpp`, `LivePair.*`): needs the B2 credential, and uses the B2 run bucket beside
  - **R2** (`AVaultOnR2GetsABackblazeBucketAndEachAloneServesEveryFile`; the R2 run bucket): a new opaque vault (small, 12 MiB
    multipart and evicted files), `vault remote add` estimate and `--yes`, ordinary passes until B2 is active, every file
    read from each bucket with the other paused and nothing on disk, both files freed with `vh fs free --yes` and read again, a
    write and a delete that wait while B2 is
    paused, a key rotation across both, then R2 taken away again with everything in it. **Passes live** (2026-12-23, dev). Its first run found that the bucket probe failed on R2, which answers PUT
    with a version id but doesn't implement ListObjectVersions.
  - **AWS** (`WhatAwsArchivesIsReadFromBackblazeWithoutARestore`): one directory in Deep Archive is read from B2, no restore
    is asked for, and with B2 paused it is unavailable, not archived. No AWS credential is kept: whoever runs it makes a
    bucket named like a run bucket (`vh-test-aws-<n>-<epoch>`), a trust anchor for a throwaway CA, a profile, and a role with
    the product's own policy (`aws::setup::s3Policy`) on that bucket, passes them in `VH_AWS_TEST` (`live::awsTarget`), and
    deletes all of it and the bucket afterwards. **Not run yet.**
- **Guard:** `LiveBucketGuard.*` (no credentials, no DB; runs in CI) proves the name checks, the orphan selection and
  the guarded provider factory. A violation fails the test even if the code under test swallows the exception.
  `tools/contracts/test_live_bucket_contract.py`: the old shared-bucket variables appear nowhere but published history; only the
  helper reads the live credential and nothing a default run uses sets `VH_LIVE_TESTS`; real adapters only in the
  helper or behind the transport seam; every bucket/queue call of the guarded clients is name-checked first; the
  pattern rejects real and near-miss names; the cleanup guard is wired; live test files reach the provider only
  through the helper; tooling has no bucket provisioning commands.
- **Run:** `(eval "$(grep -E '^export VH_R2_ADMIN_' .bashrc)"; VH_LIVE_TESTS=1 build/core/vh_unit_tests --gtest_filter='Live*')`.
  Through the per-run DB runner, `VH_LIVE_TESTS=1` hands exactly `LIVE_ENV_VARS` through on a pipe:
  `(eval "$(grep -E '^export VH_R2_ADMIN_' .bashrc)"; VH_LIVE_TESTS=1 bash bin/tests/run_unit.sh -- --gtest_filter='Live*')`.
  To check that nothing was left behind, list the account's bucket names (read-only) before and after a run; they must
  be identical.

## Provider test credentials (Phase 2 scaffold)

- Canonical file: `/etc/vaulthalla/testing/providers.env` (root:vaulthalla 0640, dir 0750). Operator-managed and TEST-ONLY:
  a test account's R2 admin key for the live tests. The package never ships, reads, rewrites or deletes it (upgrade and
  purge leave it; contract-tested), and the daemon never loads it.
- Template + tooling: `tools/lab/providers.env.example` (placeholder `CHANGE_ME` values for the live tests' R2 admin
  key `VH_R2_ADMIN_*` and the optional `VH_CF_API_TOKEN`). `bash tools/lab/test_providers.sh install|check [--host vh-storage]`
  creates the scaffold without overwriting and reports set/placeholder/missing per variable, never values.
- Harness wiring: `tools/e2e/load_env.sh` sources it when readable (override path with `VH_TEST_PROVIDERS_ENV`). Run
  provider harnesses as a `vaulthalla`-group user or via sudo. Installed on vh-storage 2026-09-30 (unfilled).
- Guard: `python3 -m unittest tools.lab.tests.test_provider_scaffold_contract`.

## Managed storage (`CloudStorageTest`, `test_cloud_storage_db.cpp`)

A fake account service answering in the cloud's as-built shapes over the http transport seam (credentials sealed with
vl-keykit `credential::seal`), real local vaults, a `VersionedBucket` per provisioned bucket (the attach controller
factory and the envelope store factory point at it) and the attach/detach engines run inline. `ops::cloud_storage::
setKeyProbeForTesting` replaces the bucket key probe; `tick(true)` forces a fetch. The suites share one schema, so the
sweep also sees earlier tests' vaults: assert on your own vault ids.

## Upgrade rehearsal

`vhh drill upgrade` answers one question before a release: does upgrading a server that is full of files lose, change,
transfer or delete anything? It installs a **released** package on private servers, fills them, upgrades them with
`apt upgrade` to the packages in `--build`, and compares. It never touches a real server or a real bucket.

```bash
P=/var/cache/vhh-upgrade/packages          # <version>/*.deb, and common/*.deb: what `vaulthalla` depends on outside Ubuntu
tools/harness/upgrade/fetch-release.sh 1.43.0 $P   # released packages from GitHub, checked against SHA256SUMS
sudo tools/harness/vhh.sh drill upgrade --from 1.43.0 --build /path/to/candidate-debs [--scale 1] [--stages ...] \
     [--worlds /var/tmp/vhh_worlds] [--keep] [--out report.json]
```

- **Servers** (`upgrade/machines.py`): whole systems (systemd, PostgreSQL, nginx, swtpm, FUSE) in rootful Podman
  containers, each on an ext4 image of its own, on an `--internal` network without a route anywhere. They run under the
  AppArmor profile `tools/harness/upgrade/apparmor.profile`, so that the host's own profiles and services stay out of it.
  Needs `podman`, `dpkg-dev`, `apparmor`, about 3 GB of memory per server and about 12 GB of disk at scale 1.
- **Buckets** (`upgrade/bucket.py`): the harness's fake S3, with archive tiers that refuse a read before a restore,
  outages, and a log of every request with the server that sent it. That log is the witness for "nothing was transferred".
- **Worlds** (`upgrade/plan.py`, pure and repeatable): `pair` is a home server (17 local vaults and one encrypted
  `mirror`+`keep_local` archive in `deep_archive`) and a public server (ten clear `mirror`+`keep_local` vaults, three local
  ones), linked, nine of the public vaults mirrored home; about 55,000 entries at scale 1, bytes scaled to a thousandth.
  `others` is one server with every strategy × policy × layout, and freed, archived, kept and limited files, two buckets,
  versions, a snapshot, trash, share links, a gift, path rules, a gateway key, a paired device and a recovery kit
  (`upgrade/features.py`). A world is seeded once on the old release and put away (`--worlds` keeps it for the next run);
  every stage starts from those same bytes.
- **What it compares** (`upgrade/record.py`, `upgrade/judge.py`): each file, folder and link through the mount (content,
  size, time, mode, owner) against what it was *and* against the plan that generated it; the stored bytes on the disk; the
  gateway's listings and bodies; rows per table; vault, sync, role, tier, bucket and device settings; what each account can
  really do; every object version in every bucket; every request.
- **Stages** (`--stages`): `home-first` and `public-first` (both orders, a spell with mixed versions, a day's use, the
  archive rebuilt from its bucket and kit on an empty server); `home-back` (only the home server restored from its backup
  on the old release, beside a public one that moved on); `others` (beside a **control** that stays on the old release
  and gets the same changes and rounds: a request only the upgraded server makes is a finding, unless migration 211's rule
  asks for it, `judge.since_211`; what each file, object and conflict has to be after changes on both sides comes from
  that rule, `features.follow`; what a bucket deleted or replaced here has to wait in the trash for a day); `trash` (files deleted right
  before the upgrade, while no bucket answers, and after it, in every strategy × policy × layout, an archive tier, two
  buckets and a local vault: each waits its time here and in the bucket, comes back with its content, then goes from
  everywhere, and the object of a name in use again stays; from 210 on, what a file held before it was written over comes
  back beside it); `busy` (apt stops the service in the middle of a large sync
  over a slow line, `Provider.pace`: every file ends up on both sides, none is sent more than twice, no other object
  changes); `full-disk` (less free than `disk.keep_free` after the upgrade: what is there stays, a refused save costs nobody
  the file, a file from a bucket waits, and with room again everything arrives); `interrupted` (killed inside
  each new migration, power cut while apt works and right after the first start, no room on the disk, buckets that don't
  answer); `way-back` (the old package over the upgraded server, which leaves vaults closed whose conflict setting is called `auto`
  now; the documented backup restored, with time and size);
  `late-restore` (that backup, on the old release, after a day's work has reached the buckets: with every bucket read-only
  before the start, as documented, it writes nothing; what it does without that step is a fact in the report, not a check);
  `restored` (the same with a backup made on the *new* release and the documented way on: every bucket read-only before the
  start; encrypted vaults first as on new hardware, with the one question and `vh vault remote catch-up all`, then on the same
  machine without a question; clear ones by themselves from 211 on, before it through `cache` and `ask`; nothing may be lost);
  `faults` (damage planted on purpose, each of which has to be found).
- **A difference that is right** is not silenced: `Rehearsal.same(..., allow=)` takes a function that returns *why* a finding
  is expected, and the report counts it under "explained". What a migration changes on purpose goes into `judge.BY_DESIGN`
  under its file name, and counts only while that migration is among the new ones. What a migration has to leave on a server
  that was in use goes into `judge.PROMISED` (a count of rows that break it), asked after every upgrade.
- **How old a world is doesn't matter** (`world.last_upload`): every stage starts as if the last upload was an hour ago, and
  the day's work after an upgrade comes after three quiet days. A world seeded the day before once stopped its encrypted
  vaults (`max_remote_index_age`), and only the archive's rebuild showed it: now a round that ends `stalled` or in an error
  is a finding by itself.
- **A deletion waits since migration 209**, so an object is not gone after a pass. A check that expects it gone empties the
  trash (`world.empty_trash`) or lets its time pass (`world.trash_waited`, which moves `held_since`, not the clock), and asks
  `world.keeps_trash(server)` first: the control and one side of a mixed pair run the old release.
- **When the next release changes behaviour** (hybrid vaults, `mirror` without a conflict policy, …): add its vaults to
  `plan.py` (raise `SHAPE`), its setup to `features.py`, its settings to `record.settings`, and what may differ from the old
  release as `allow` in the stage that sees it. New steps after the upgrade go into `Rehearsal.use_pair` and
  `features.after_use`; a new stage is a method and a name in `STAGES`.
- **Faults of 1.43.0 it showed** (2026-12-26), none caused by the upgrade: a vault listed with `vh vault sync reconcile`
  couldn't be rebuilt from its bucket, and a file that reached a clear `cache` vault through its bucket was empty on the
  mount until a restart (both fixed since, and green from 1.43.0 to `main` at 255eea61); a server restored from an older
  backup without the read-only step deletes or overwrites newer files in clear `keep_local` buckets (212 on: it asks).
- Seeding the full `pair` takes about 50 minutes (`Registry::cacheEntry` walks every cached path per file, so a server gets
  slower as it fills); keep the world with `--worlds`. `others` takes 3, and its stages can run side by side.
- The judges, plans, provider and agent have unit tests without a server: `tests/test_upgrade_rehearsal.py`.
- **It can't show**: a TPM chip (swtpm stands in), a provider's own behaviour (real S3 or R2: consistency, throttling,
  retrieval times, bills), files of real size (over 5 GB they are a few MB here) and the hours a real archive takes,
  another kernel or Ubuntu release than the image's, a remote PostgreSQL, Desktop as a client (a stand-in pairs and lists),
  and what a server gathered over months that the plan doesn't have.
