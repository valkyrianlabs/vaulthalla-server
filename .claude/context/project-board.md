# Project board (GitHub Projects v2)

The Roadmap board (vaulthalla org project #6, public) is meant to be read and driven by agents. It followed the
repository between orgs, and GitHub cannot transfer a project, so each move is a copy refilled from a snapshot: vaulthalla #4
until 2026-10, valkyrianlabs #1 until 2026-12-31. Both old boards are closed and point here. Its
meaning lives in `.github/project/schema.yml`: fields, options, `area:*` labels, views and the
Ready gate. `tools/project/board.py` reconciles a project to it. Read the schema before triaging
or picking up board work; do not infer field meaning from option names.

## Products

The Roadmap covers the Vaulthalla product family. An issue lives in the repository whose code it changes, and the
repository is the product:

| Product | Repository | View |
|---|---|---|
| Vaulthalla Server (daemon, CLI, web console, packaging) | `vaulthalla/server` (public) | Server |
| Vaulthalla Desktop (macOS app, File Provider) | `vaulthalla/desktop` (public) | Desktop |
| Vaulthalla Cloud (vaulthalla.cloud services daemon) | `vaulthalla/cloud` (private) | Cloud |

- **Cross-product work:** split it into one issue per repository, linked as sub-issues or blocked-by. A server change
  that Desktop consumes is a server issue plus a desktop issue, never one issue covering both repositories.
- **Private repositories:** the board is public, but items from vaulthalla-cloud are visible only to org members.
- **Auto-add:** each repository needs its own Auto-add workflow on the board (Team plan allows several; set in the
  board's Workflows page, there is no API).
- **Not on this board:** Apthalla and the shared `vl-*` libraries are separate products.

## Model

- **On the issue** (travels with it): Issue Type (org-level: Bug, Feature, Task, Docs, Packaging,
  Security, Research), sub-issues (anything L+), blocked-by (replaces a "Blocked" status),
  `area:*` labels (where the code is; each area lists paths, context docs, seed Hazards/Proof),
  `needs:repro` / `needs:decision`.
- **On the board**: Status (Inbox → Triaged → Ready → Claimed → In review → Done, plus Parked),
  Priority, Size, Clarity, Autonomy, Hazards (multi; `none` = assessed, empty = unknown),
  Proof (multi; = `tools/dev/verify.sh` profiles + `lab-smoke`), Agent, Handoff, Last touched.
- Automation must key off labels/issue events: Actions can trigger on `issues` (`labeled`,
  ...), but project field changes (`projects_v2_item`) only reach org webhooks and Apps.

## Working an item (agents)

1. Pick from the **Agent queue** view (`status:Ready`, Autonomy Autonomous or Checkpointed).
   Autonomy is capped by Hazards (`max_autonomy` in the schema). Checkpointed means stop for
   approval on the plan and before any Hazard action.
2. Claim: Status = Claimed, Agent = your session/agent name, Last touched = today.
3. Read the context docs of every `area:*` label; obey each Hazard's rule (they mirror the
   CLAUDE.md hard rules).
4. Prove with every Proof value; report in the CLAUDE.md handoff format.
5. Leave: PR open → Status = In review; stopping early → Handoff = next action (or a link to a
   handoff comment), keep Last touched current. Claims older than 7 days are reclaimable.

Field writes: `gh project item-edit` (single-select/text/date), multi-select only via
`gh api graphql` (`updateProjectV2ItemFieldValue` with `multiSelectOptionIds`). The installed
`gh` is 2.45.0 (Ubuntu); it has no native multi-select, view, issue-type or sub-issue commands.

## Tool

```bash
python3 tools/project/board.py lint                 # Ready gate + stale claims, read-only
python3 tools/project/board.py apply                # dry run against #6 (all commands default to dry run)
python3 tools/project/board.py snapshot > snap.json # backup before production writes
```

Writes need `--apply`; writes to #6 also need `--production`; repo labels need `--labels`;
issue label writes in `migrate` need `--issue-writes`. `apply` preserves option ids (renames
keep values), keeps retired options while in use, never drops unknown options, and compares
view columns as a set (GitHub imposes its own column order). Group-by, sort and board column
field are not settable via API: `apply` prints them as a by-hand list (tracked in #181).
`migrate` is schema-driven: it moves items off `retire_options` and seeds empty Hazards/Proof
from area labels; retiring an option is `apply` → `migrate` → `apply`.
`ProjectV2.items(query:)` evaluates view filter syntax, which is how filters were verified.
`seed-sandbox` copies items into a private copy (`gh project copy`) for rehearsing schema
changes; it strips the copy's built-in workflows first (the copy brings Auto-close enabled).
`transfer` rebuilds a board from a `snapshot` in another owner's project (made with `gh project copy`, which
brings fields, options, iterations, views with their group/sort settings and the built-in workflows, but not
the Auto-add workflow or any items): it adds issues, PRs and drafts in board order, sets their values by name
and re-applies issue types (org-level, so they are lost if the new org lacks one at transfer time). It is
idempotent and prints every value it could not map.

Gotchas: `gh issue create --project` fails on gh 2.45 (it queries the removed classic Projects
API); create the issue, then add it (#6's auto-add workflow usually picks it up). Draft items
cannot carry labels, so `migrate` skips them.

## Rollout status

Schema v1 is live on #4 since 2026-10-09 (rehearsed first on a since-deleted sandbox copy).
Pre-rollout snapshot: `.claude/scratch/board/prod-4-pre-rollout-2026-10-09.json` (gitignored;
holds the deleted Domain/Subsystem/Contributor Fit/Estimate values). Post-migration triage done the
same day: `board.py lint` reports 0 problems; bug-labeled issues typed Bug; #96 and #118 moved to
Triaged with a Handoff line; the dogfood findings #157–#168 and #170–#173 are sub-issues of #156;
`needs:decision` marks #118, #162, #164, #166 and #168. View group/sort/
column settings by hand: #181 (Parked, low priority while there are no outside contributors).

macOS initiative additions, live on #4 since 2026-10-12 (additive; option ids kept, no item values
changed; pre-change snapshot `.claude/scratch/board/prod-4-pre-macos-2026-10-12.json`):
- Labels: `platform:macos`, `platform:linux` (only where a change also touches Linux code paths),
  `hardware:apple-silicon` (needs validation on Apple Silicon), `needs:review` (a proposed
  design awaiting maintainer review; `needs:decision` stays for a concrete choice that blocks
  work). `needs:review` is in the Ready gate's `forbid_labels` and in the Needs info filter.
- Hazards `macos-system-policy` (system extensions, Reduced Security, service accounts,
  LaunchDaemons, keychain ACLs; capped at Checkpointed). Proof `macos` (native Homebrew Meson
  build + unit tests on hosted arm64 CI or a Mac).
- View `macOS` (free text `macOS`: the `platform:macos` label or "macOS" in a title, so label-less Roadmap drafts show too; project filters AND their terms, no OR; sort Priority asc and group by Status set by hand, #181).
- Repo milestones `macOS A`–`macOS F` (Native core, Working storage, Operational parity,
  Distribution, Finder, Native app) group the initiative's sub-issues.
