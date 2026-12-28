# Vaulthalla

A Linux-native, self-hosted cloud: a C++23 daemon with a native FUSE filesystem, encrypted vaults (AES-256-GCM,
TPM2/swtpm-sealed secrets), RBAC, local and S3/R2 storage with cost guardrails, an S3-compatible gateway,
a `vh` CLI over a unix socket, and a packaged Next.js web console. It ships as a single Debian package
`vaulthalla` from the Valkyrian Labs APT repository `apt.valkyrianlabs.com` (`apt.vaulthalla.sh` is an alias of the same index, signed by the same Valkyrian Labs LLC key). It is a product of Valkyrian Labs LLC, which owns its copyright and trademarks (NOTICE, TRADEMARKS.md, `debian/copyright`), and was built mostly by hand by its founder and maintainer (Cooper). Version: `VERSION` (kept in sync by `vlr version`).

**Current phase: production hardening.** The build → package → publish → install/upgrade → run pipeline
has to become trustworthy on real hosts. Start with `.claude/context/production-hardening.md`: it has a
live P0 (the DB pool wedges after a PostgreSQL restart, which hangs FUSE and `apt upgrade`) plus the backlog.

## Map

| Path | What | Deep context |
|---|---|---|
| `core/` | C++ daemon `vaulthalla-server`, CLI `vaulthalla-cli`, `usage/` (help + manpages), `tests/{unit,integrations}`, `tools/` (sandboxed preview helpers shipped as optional packages `vaulthalla-preview-{cad,media}`) | `.claude/context/architecture.md` |
| `web/` | Next.js 16 / React 19 console: typed ws client + TanStack Query, `components/ui` design system, hard per-route JS budgets | `.claude/context/web-client.md` |
| `deploy/` | runtime config, `psql/000…115` migrations, systemd units, nginx template, `lifecycle/` (Python behind `vh setup/teardown`) | `.claude/context/packaging-lifecycle.md` |
| `debian/` | package metadata + maintainer scripts (the lifecycle source of truth) | `.claude/context/packaging-lifecycle.md` |
| `release.toml`, `.release/` | vl-release (`vlr`) contract: versions, Debian package contract, APT publication; staged release notes + changelog for the next release | `.claude/context/release-pipeline.md` |
| `.github/` | `build_and_test.yml`, `release.yml` (a thin `vlr` transaction), composite actions, self-hosted runners | `.claude/context/release-pipeline.md` |
| `bin/` | source install/uninstall/test-env scripts (dev helpers, **not** apt semantics) | `.claude/context/testing.md` |
| `docs/` | operator docs (Payload Markdown, published by `pmdocs`) | `.claude/context/docs-authoring.md` |
| `design/` | architecture specs under review, never published (`design/encryption/`: #329 formats, migration, recovery, opaque vaults, claims; golden vectors with `--check`) | `design/encryption/README.md` |
| `tools/{smoke,e2e,dev}` | S3 gateway smoke, Playwright env, share preview smoke, `dev/verify.sh` (shared verification entrypoint) | `.claude/context/testing.md` |
| `tools/contracts/` | product contracts (Debian packaging, maintainer scripts, shipped migrations, release workflow) | `.claude/context/packaging-lifecycle.md` |
| `.github/project/`, `tools/project/` | Roadmap board schema (fields, `area:*` labels, views, Ready gate) + `board.py` reconcile/migrate/lint | `.claude/context/project-board.md` |
| `tools/harness/` | Tier B integration engine: private daemon instances, multi-surface seeded sessions, oracle/parity/canary judges, trace replay/shrink, regressions, fault fixtures, the upgrade rehearsal (`vhh drill upgrade`), agent gateway | `.claude/context/testing.md` |
| `tools/lab/` | real-host tooling: ws client, CLI↔web parity smoke, ws churn, `lab_smoke` (real-apt upgrade check), TEST-ONLY S3/R2 credential scaffold, `pentest/` (seed/verify/publish/reset a synthetic authorized-pentest fixture; seeding mutates the lab) | `.claude/context/phase1-results.md` |

Phase 1 (packaging/upgrade/release hardening) results and how candidates are proven on the lab: `.claude/context/phase1-results.md`.
Phase 2 (one CLI/web operation layer, security fixes, v1.8.0 candidate) lab matrix and open items: `.claude/context/phase2-results.md`.
Web console overhaul + dogfood (design system, data layer, budgets, e2e suites, bugs filed): `.claude/context/web-dogfood-results.md`.
macOS port (seams, Mac build/test, clang/libc++ gotchas): `.claude/context/macos.md`.
Upstream control plane (S3/R2 bucket administration, protection locks, event-driven sync; #237/#96; vault read
grants, migration 155): `.claude/context/upstream-control-plane.md`.
File recovery (local snapshots, local versioning, AWS provider versioning, cost disclosure; migration 111):
`.claude/context/recovery.md`.
The trash (how long deleted and replaced files wait, restore, low disk, repeated saves; `ops::trash`, migration 209) and
uploading over a file (keyed content fingerprints, the file's own date, `fs.replace.check`; `ops::replace`, migration 210):
`.claude/context/trash.md`.
Smart versioning (what is kept when somebody changes a bucket without Vaulthalla, and deciding about it; `sync::outside`,
`vh vault sync outside`, migration 214): `.claude/context/outside-changes.md`.
Bucket vaults (one rule for buckets with readable names, conflict setting, what isn't taken over, a bucket that isn't the same,
the trash's 24-hour window for what a bucket caused; migration 211): `.claude/context/bucket-rule.md`.
Hybrid vaults (each top-level entry stored on disk or in the cloud only, conversions; migration 211):
`.claude/context/hybrid-vaults.md`.
Vault key backup and restoration (key check, `vault.keys.*`, `vh vault keys status|export|import`; Desktop S2/S6):
`.claude/context/key-backup.md`.
Filesystem change journal (migration 115 `fs_change_log`, `fs.changes.list`, ws push; Desktop File Provider):
`.claude/context/change-journal.md`.
Health findings (classes, acknowledged and silenced state, `health.*`, `vh health`, migration 172):
`.claude/context/health-findings.md`.
AWS IAM Roles Anywhere (temporary AWS credentials for S3 keys and SES email, the node's AWS certificate authority, migration
201; every AWS signer goes through `aws::credentialsFor`): `.claude/context/aws-roles-anywhere.md`.
Lockbox (one-time sealed credential requests; envelope held in memory only, migration 175; #511):
`.claude/context/lockbox.md`.
Opaque vaults (a vault hosted as ciphertext only for a key owner elsewhere; the one typed refusal `opaque_vault`,
migrations 184-185; #553, #554, epic #552): `.claude/context/opaque-vaults.md`.
Opaque copies, the offer handshake (a core offers a vault to a linked server as ciphertext only; `peer.opaque.*` through
one allowlist choke point, migration 186; #554 slice B+C), the object lane the ciphertext travels on (`/peer/opaque/…`,
slice D), the publisher that sends it (the vault's opaque chain, `vh mirror opaque sync`, migration 187; slice E),
the service that publishes after every change (`OpaqueCopyPublisher`, migration 188; slice E2), recovery from a
copy plus replay detection (`vh vault recover --from-copy|--from-dump`, migration 189; slice F), and ending and removing
a copy (`vh mirror opaque end|remove`, vault deletion's `--remove-copies|--keep-copies`, migration 190; slice G1), the
claim in place (`--from-held`) and the claim verifier with orphans claimed over the link (`vh mirror opaque orphans`,
`vh vault recover --from-orphan`, migration 192; a kit alone through claim envelopes, migration 193; `--keep-copy`
re-binding the orphan to the claimant, migration 194; the proof bound to the holder's attestation key, migration 195):
`.claude/context/opaque-mirror.md`.
A server restored from an older backup and its buckets (its own newer state is taken in, else one question: `vh vault remote
catch-up all`, migration 212): `design/sync/restored-server.md`.
Other context: `.claude/context/environment.md` (VM topology: this box, the lab, dev-db, price bot), `link-sharing.md`
(share model, invariants, open gaps), `history/stats-dashboard.md` (dashboard design log).
`.claude/scratch/` is gitignored working notes, including the pre-migration Codex archive. Use it for
in-flight plans; promote durable facts into `.claude/context/`.

## Commands

```bash
meson setup build -Dbuild_unit_tests=true && meson compile -C build   # core: unity, -O0 (= PR CI; packages are -O3); `make build` is broken (conan)
meson test -C build --print-errorlogs                                 # unit tests (DB-backed: see testing.md)
make test && make itest                                               # DB-backed unit tests + Tier A proofs, isolated (sudo; never touch the dev install)
sudo tools/harness/vhh.sh run --target launch --build build           # Tier B multi-surface engine (see testing.md)
pnpm --dir web typecheck && pnpm --dir web lint                       # web ("pnpm test" = the same two)
vlr check && vlr version check                                        # release contract + version drift (VERSION/meson/package.json)
bash tools/dev/verify.sh [profiles]               # surface-aware verification (see /verify)
bash .claude/skills/lab/scripts/inspect.sh                            # read-only lab health snapshot (see /lab)
```

Skills: `/verify` (proof per surface), `/lab` (vh-storage procedures and FUSE hazards), `/vl-release` (staged release docs,
versions, cutting releases), `payload-markdown` + `payload-markdown-docs` (doc authoring; vendored by `pmdocs install skill --claude`).

## Hard rules

- **Never kill by substring** (`pkill -f`, `pgrep -f vaulthalla`, `killall`, `fuser -k`). IDE/agent processes
  carry `/srv/vaulthalla` in argv. Stop exact systemd units. `vaulthalla*` unit globs also match
  `vaulthalla-price-bot.service` on this VM (the separate price-bot repo that drives S3 cost estimates).
- **Anything touching `/mnt/vaulthalla` can block forever** if the daemon is wedged. Use `timeout`, prefer
  `/proc/self/mountinfo` and fusectl counters, and use `df -x fuse.vaulthalla-fuse`.
- **vh-storage is production.** Read-only inspection is fine. Every mutation (install, restart, dpkg,
  DB, unmount, kill) needs explicit approval in the current conversation. See `/lab`.
- **Destructive local commands need a heads-up:** `make dev|uninstall|clean-full` tear down or replace
  the live dev install on this VM. This VM is disposable, but say what you're about to wipe. Tests (`make test`,
  `make itest`, `tools/harness`) are isolated and need no heads-up; root-only harness settings live in
  `/var/lib/vaulthalla-harness/db.env`, never printed.
- **Secrets on disk, never print or commit them:** repo-root `.bashrc` (the only local env file),
  `/etc/vaulthalla/vaulthalla.env`, `cloudflare.ini`, `config.yaml` at the repo root (gitignored override). Source them; don't cat them.
- **No tags, pushes, releases, or workflow dispatches** without explicit instruction. A `v*` tag publishes to the real APT repo.
- **Release history and versions are vl-release's:** never hand-edit `debian/changelog`, `RELEASE_NOTES.md` or version
  numbers (`vlr version`). Material changes add **their own fragment files** in the same change:
  `.release/notes.d/<issue>-<slug>.md` (user-facing) and `.release/changelog.d/<issue>-<slug>.md` (package-facing
  bullets). Don't edit the shared `RELEASE_NOTES_NEXT.md`/`CHANGELOG_NEXT.md` from a feature branch: every PR that
  did conflicted with every other open PR. The release title (line 1 of `RELEASE_NOTES_NEXT.md`) is set when the
  release is planned. See `/vl-release` and `vlr help staging`; run `vlr check` before calling substantial work done.
- **Builds are silent (AGENTS.md):** anything pushed to GitHub, branch or PR, compiles on Linux and macOS with no output
  but progress: no warnings, notes or chatter from `meson setup` or the build. Check with `tools/dev/quiet-build.sh`;
  CI fails on anything else. Fix causes, never suppress them.
- **Unity build:** no new file-scope `using namespace` in `core/src/**/*.cpp`, keep `LC_ALL=C sort` source
  discovery, and never weaken unity/warning flags to get green.
- **Maintainer scripts:** idempotent, never overwrite `/etc/vaulthalla/config.yaml`, never destructively reset
  DB/nginx/TPM/web cache on upgrade, tolerate every Recommends being absent, and never block indefinitely.
- **Migrations:** new `deploy/psql/NNN_*.sql` takes the next number and must be safe on upgraded installs.
- **HTTP upload staging through FUSE (`.upload-http-*.part`) is intentional.** Don't move it out of FUSE.
- **The RBAC rules, identity models and resolver cores are vl-rbac's** (`subprojects/vl-rbac.wrap`, MIT, shared with
  Desktop): permission sets, roles and their templates, globs, the filesystem path decision, `rbac::identities`, the
  vault/admin resolver cores. Same `#include "rbac/..."` and `vh::rbac` as before; `core/{include,src}/rbac/` keeps only
  the daemon's side (resolver shells, filesystem ContextPolicy, `rbac/fs/{Decide,Share,...}`, s3, Actor, Mirrored).
  A change to a rule, model or core lands in `valkyrianlabs/vl-rbac` first (its CI and unit tests), then bump the wrap
  and its `packagecache/` tarball here (`git archive` of the commit, `xz -9 -T1`, new `source_hash`). Never re-add a
  library path under `core/` (`tools/contracts/test_rbac_library_contract.py`); architecture.md has the layout.
- **Share overwrite goes through filesystem RBAC** (`FilesystemAction::Overwrite`), never a share-only shortcut.
- **Stats never fake health.** Unknown values are `null`/`"not_available"`, and the backend owns severity.

## Cryptographic sovereignty

`SOVEREIGNTY.md` (repository root) is binding; the quoted text and its summary are in `AGENTS.md`.
The objective is cryptographic sovereignty, not compliance with an institutional profile: independently developed,
publicly analysed, published constructions; as few dependencies on government-selected parameters and agency-designed
primitives as practical; sound mathematics kept whoever standardized it; nothing inferred without evidence; forced
dependencies recorded as exceptions; no silent downgrade. Read it before any work that touches cryptography, key
custody or trust boundaries, and never change an existing algorithm or default on your own initiative.

## Compatibility policy (security first)

Full text: `docs/contributors/compatibility-policy.md`. Binding for agents:

- **No hypothetical compatibility.** Without a verified customer dependency, build the cleanest secure design: no
  transitional releases, legacy fallbacks, redundant secret copies or downgrade paths unless a concrete operational
  need is recorded. Don't stop to ask the maintainer about hypothetical deployments.
- **Security beats compatibility.** A confirmed vulnerability, insecure default or unsafe trust boundary may, and
  may have to, be fixed with a breaking change.
- **Breaking never means losing data.** Customer data, encryption keys and recovery material stay recoverable:
  verify conversions before removing the old form, never silently regenerate an irreplaceable secret, never leave
  encrypted storage undecryptable.
- **Escalate only** for risk of irreversible data or decryptability loss, a verified customer disrupted without a
  safe migration, competing security properties that need a product decision, or a change to key custody or trust
  boundaries. Name the concrete risk and recommend a resolution.
- **Document the decision** for every breaking change (rationale, affected interfaces/formats, operator migration
  steps) in the PR and the change's release-note fragment (`.release/notes.d/`).

## Working conventions

- Root-cause first: find where state diverges, fix it at the source, and add a regression guard (test or contract check).
- Forward-declare through the subsystem's `Fwd.hpp` (e.g. `rbac/identities/Fwd.hpp`, `<pqxx/types>`), not ad hoc
  `namespace vh::x { struct Y; }` blocks (see architecture.md, Build graph).
- Run the proof for the surface you touched (`/verify`), and report exactly what ran, what passed, and what was skipped.
  Runtime/packaging changes aren't proven by unit tests alone. Say whether a lab install was done.
- Keep `.claude/context/*` true. When code changes a fact recorded there, update the doc in the same change.
- Handoff format: **Outcome**, **Scope** (files/subsystems and why), **Validation** (commands + results), **Risks**,
  **Next action**.
- The review hotspots, in order, are: behavior regressions; auth/RBAC/share scoping; FUSE and DB-pool blocking paths;
  maintainer-script idempotency and upgrade safety; secret handling; unity-build namespace leaks; ws command
  typing (`WebSocketCommandMap`) kept in sync with core handlers.
