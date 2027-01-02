# Web client (`web/`)

- Next.js 16 app router + React 19, TypeScript strict, Tailwind 4. `output: 'standalone'`.
- Toolchain: Node `24.13` (`web/.nvmrc`), `packageManager: pnpm@11.0.8`. `web/package.json` also carries `version`
  (release-managed, kept in sync with `VERSION`).
- Scripts: `dev` (turbopack), `dev:e2e`, `build`, `start`, `typecheck` (`next typegen && tsc --noEmit`: generates `next-env.d.ts`, so it works without a prior build), `lint` (`eslint src`),
  `colors` (design-token guard), `test` (= typecheck + lint + colors + `test:unit`), `test:unit` (`node --test
  'src/**/*.test.ts'` on Node's own TypeScript stripping: no runner dependency, nothing in the bundle; tested modules
  must be pure, use erasable syntax only and import each other by relative path **with** the `.ts` extension, which
  `allowImportingTsExtensions` in `tsconfig.json` permits; `@/` aliases don't resolve under plain Node),
  `budgets` (first-load JS gate, needs a `build`), `test:e2e` (Playwright, `web/tests/e2e`).

## Architecture (since the 2026-10 overhaul)

- **Transport:** `src/lib/ws/client.ts` — one `WsClient` class for the console socket (`/ws`) and the anonymous
  share socket (`/ws/share`): connect deadline, exponential backoff with jitter, reconnect on `online`/visible,
  per-command timeouts (`COMMAND_TIMEOUTS`; a timeout means "no answer yet", never "failed"), stale-socket guards,
  typed `WsError` kinds (`unauthorized | denied | not_found | invalid | conflict | needs_confirmation | error |
  timeout | disconnected | aborted`) from the envelope `status` + `data.code`.
- **Session:** `src/lib/session.ts`. The access token lives **in memory only**; the HttpOnly `refresh` cookie set at
  the ws handshake re-issues it (`auth.refresh`) on every page load. Single-flight refresh; an `UNAUTHORIZED`
  response refreshes and retries once (the router never ran it). Logout sends `auth.logout` (the server
  ends the sign-in in every tab of the browser: their sockets close, and `SessionGate`'s re-check on reconnect sends them
  to `/login`; `tests/e2e/sign-out.spec.ts`), runs every
  `onSessionReset` handler, clears legacy `vaulthalla-*` keys and hard-navigates to `/login`. `login()` reconnects the
  socket first (`WsClient.reconnect`) so the signing-in socket owns the browser's current cookie (#354: the server
  never lets a socket adopt another socket's cookie), and treats `already_signed_in` as "another tab won": it
  `auth.refresh`es instead. Account › Security › Sessions (`features/account/SessionsPanel.tsx`) lists and revokes
  the user's sessions (`auth.sessions.list|revoke`).
- **MFA sign-in (#357):** `login()` returns `{status: 'signed_in'}` or `{status: 'pending', code, pending}` when
  `auth.login` refuses with `mfa_required` / `mfa_enrollment_required` (`WsError.data` carries refusal data;
  `models/mfa.ts` `readPending`). The socket that sent the password is pending until a factor succeeds on it, so
  `LIFECYCLE` also holds the pending allowlist (`auth.mfa.verify|cancel` and the five enrollment commands; core
  `auth/mfa/Pending.hpp`, `tools/contracts/test_mfa_pending_contract.py`), and `completeSignIn(user)` marks the
  session authenticated once the answer's envelope token arrived. `LoginForm` swaps the form for
  `features/auth/mfa/MfaSignIn.tsx` (`next/dynamic`: not in `/login`'s first load): **SecondFactor** (Use passkey /
  security key, authenticator code, "Use a recovery code"; a stale passkey challenge is renewed with
  `auth.mfa.verify {method: 'webauthn'}` first; `mfa_invalid` carries the next challenge and attempts left;
  unauthorized / `mfa_expired` / 0 attempts send it back to the password) and **Enrollment** (Create passkey
  (recommended) or an authenticator app, then the ten recovery codes behind an "I saved them" checkbox; the
  acknowledgement signs in; then a nudge to add a second passkey). A recovery-code sign-in lands on
  `/account?recovery=1#security`. Shared setup pieces in `features/auth/mfa/setup.tsx` (`PasskeySetup`,
  `TotpSetup`, `RecoveryCodes`). WebAuthn JSON in and out: `lib/webauthn.ts` (base64url, options from JSON,
  credentials to the members the daemon reads; unit-tested). The TOTP QR code is drawn locally: `lib/qr.ts` (byte
  mode, level M, versions 1..10; pinned matrices decoded with zbar) rendered by `components/ui/QrCode.tsx`. Wording:
  "Passkey / Security key", hint "Works with 1Password, your device’s passkey manager, and security keys"
  (`PASSKEY_LABEL`, `PASSKEY_HINT`). Account › Security › Sign-in factors (`features/account/MfaPanel.tsx`, itself
  `next/dynamic` for the `/account` budget; dialog in `MfaSetupDialog.tsx`): `auth.mfa.status`, rename, add passkey /
  authenticator app, recovery codes remaining and "Make new codes" (step-up through the shell's Step-up dialog), the recovery
  banner, and Remove per factor (#359).
- **Passkey sign-in (#358):** `LoginForm` has **Sign in with passkey** (`data-testid="passkey-sign-in"`, hidden when
  the browser has no WebAuthn or the server answers `invalid`: no `auth.webauthn.rp_id`) and the username field is
  `autocomplete="username webauthn"`. The ceremony is `features/auth/passkeySignIn.ts`, imported on demand (not in
  `/login`'s first load, 168.9 of 170 KB): the button reconnects (like `login()`, #354), asks `auth.passkey.options`,
  runs `navigator.credentials.get` and sends `auth.passkey.login` on the same socket (the challenge is bound to it);
  where `PublicKeyCredential.isConditionalMediationAvailable()` the page also keeps an autofill request
  (`mediation: 'conditional'`) open, renewed before its 120 s challenge lapses, and aborts (and awaits) it before a
  password sign-in or the button. `auth.passkey.*` are in `LIFECYCLE`. Chrome's virtual authenticator answers a
  conditional request by itself, so `mfa.spec.ts` turns the autofill off (`withoutAutofill`) except in the spec that
  tests it.
- **Step-up (#359):** a command refused with `step_up_required` (`WS_CONTRACT_STEP_UP` lists the annotated ones) is
  handed by `WsClient` (`onStepUp`) to `lib/stepUp.ts` (a tiny store in every first load); `AppShell`'s `StepUpMount`
  loads `features/auth/stepup/StepUpDialog.tsx` on first use. The dialog names the action (`models/stepUp.ts`
  `STEP_UP_ACTION`), runs `auth.stepup.begin` and `auth.stepup.finish` (passkey; password + authenticator code; or the
  password alone where the server offers it), and the client resends the original request once. Cancel rethrows the
  refusal. Within a family grant's window the server doesn't ask again. `mfa.spec.ts` covers a role change.
- **Identity checks (design/core/identity-gates.md):** family `identity` rides the same dialog with the refusal's
  `vault_id`; one answer covers every queued identity refusal (`lib/stepUp.ts`), `identity_check_paused` shows the wait,
  and dismissing (Cancel, close, navigating away) sends `auth.stepup.cancel` and, when it was opening a vault, goes
  back with a quiet notice (never a sign-out). `WsClient` asks once more when a resend is refused for identity
  (settings.update turning `all_vaults` off). HTTP lanes ask first (`features/vaults/identity/ensure.ts`: downloads,
  uploads, previews). Lock state + "Lock now" (`IdentityLock.tsx`) in the vault list, vault header and files toolbar;
  vault Settings › Identity check (`IdentityCheckPanel.tsx`); server `warnings` via `IdentityWarnings.tsx` on the
  gateway buckets/credential sheet/vault Gateway tab and share dialog/lists. Nothing renders for unprotected vaults.
- **Server data:** TanStack Query over ws (`src/lib/query.ts`: `useWs`, `useWsMutation`, `invalidate`, `fetchWs`).
  Polling = `refetchInterval` (deduped, ref-counted, paused in hidden tabs). No Zustand stores for server data;
  Zustand only for client state (transfers, UI prefs, confirm/palette state).
- **Server policy:** `src/lib/serverPolicy.ts` `useServerPolicy()` reads `settings.policy.get` (any signed-in user:
  `sharing.*` switches and `vaults.s3.*` defaults). `features/shares/policy.ts` turns it into the share kinds that
  may be created: FilesPage drops "Share link…" when none, the share dialog offers only allowed kinds, and
  `SharingNotice` (`data-testid="sharing-disabled-notice"`) explains on link lists. The new-vault form seeds its S3
  strategy/conflict from the defaults unless the user changed them. The daemon enforces all of it; the UI only hides.
- **Permissions (UI only):** `src/lib/permissions.ts` `useCan({superAdmin|permission|anyOf|prefix})` over the
  session user's admin-role permission bits. Gate on the permission core checks: Health, the health badge and system
  storage sizes use `STATS_VIEW` (`admin.stats.view`, core `ops::stats::canViewSystem`, #166); vault pages just ask
  for `stats.vault.*` and render the typed denial. `isAdminUser`/`useIsAdmin` mirror core `User::isAdmin()` and only
  remain inside `isSuperAdminUser` and the vault owner pickers. Nav items declare `requires`; pages render a typed denied state.
- **Design system:** tokens in `src/app/globals.css` (dark only; one cyan accent; canvas `bg`, `rail`, panels; the
  translucent `surface-1/2/3`; `line`, `selection`; text as solid tones `fg/-muted/-subtle/-faint`, each at least 4.5:1 up
  to `surface-3`; status `ok|info|warn|danger|unknown`; `series-1/2/3` for charts, never status; utilities `glass`,
  `glass-strong`, `panel`, `tabular`, `skeleton`, `wordmark`). Primitives in `src/components/ui/*` (Button, IconButton, Field/Input/Select/Textarea,
  Choice (native Checkbox/Switch), Dialog/Sheet, `confirm()`, Menu (Dropdown + pointer-anchored context menu, Radix
  lazy-loaded on first interaction), Popover (lazy), CSS-only Tooltip, LinkTabs/Segmented (`Tabs.tsx`) and Tabs with panels (`PanelTabs.tsx`, brings Radix: 9 KB), Badge, StatusIcon, StatusChip, Notice/StatusLine, Panel/
  PageHeader, Empty/Error/QueryState, Stat tiles/Meter/SegmentBar, Sparkline, DataTable, `notify`, `icons.ts`).
  `bin/check-colors.mjs` fails on raw palette/arbitrary colors outside `components/ui`. `/dev/ui` (development
  builds only) renders every primitive. The name beside the logo is `wordmark` (Helvetica Neue); no serif type anywhere.
- **Status is never colour alone:** warning and error are close in hue, so `Badge` puts the tone's icon (`StatusIcon`: triangle for
  warning, crossed circle for error) before the word for every status tone; `dot` only shows for accent and neutral, `icon`
  replaces the tone's own. `StatusChip` is the one-word health state (Healthy, Idle, Warning, Critical, Unknown;
  `healthState.ts` reads the backend's word, unknown when it doesn't know it). `Sparkline` (`sparklineShape.ts` has the
  geometry) leaves gaps open, draws itself once and only takes series colours. The health overview uses both.
  A message box is `Notice`, a single line of that kind `StatusLine` (both `components/ui/Notice.tsx`): never a tinted box or
  tinted text without its icon. A count in the top bar is `CountMark` (icon and figure beside the glyph, not over it).
- **Motion:** durations `duration-instant|quick|base|slow|long` (80, 140, 220, 320, 620 ms) and `ease-enter|exit|snap`, from the
  custom properties in `globals.css`; a bare `transition-*` is quick and enters. Reduced motion stops every loop and all travel there and
  leaves 80 ms fades; a new looping animation needs its `--animate-*: none` in that block. `tests/e2e/shell-motion.spec.ts`.
  `animate-live` is the one loop a page may have (it runs only while the readings really are live and the tab is visible); digits roll
  (`health/overview/RollingText`) only when the server reports another value.
  What opens grows out of the control that called it (`animate-grow-in`), and a dialog goes back there (`shrink-out`; it reads the
  focused element while it mounts). Menus and popovers use Radix's origin. Sheets slide from their edge (`animate-slide-in|out`,
  `--from`). Exits are `<Leaves/>`, the last child of every surface and overlay (`components/ui/Leaves.tsx`): React and Radix let go at
  once, so the focus is back and the same button opens again right away; only the DOM node stays for the exit (`data-leaving:animate-*`,
  inert, without ids, roles or test ids), and a reopen turns it round. It also plays when a page drops the whole dialog.
  A dialog gives the focus back to what opened it (`focusCaller`). `tests/e2e/surface-exit.spec.ts`.
  **A dialog loaded with `dynamic()` needs `{ ssr: false }`:** without it, it has no Suspense boundary and the whole page blinks out
  (and loses the focus) the first time the dialog loads.
  `DataTable` rows glide to a new place, fade in, and fade out where they stood (`rowMotion.ts`, up to 80 rows, 3 leaving). `Changing` rolls a figure in when it changed,
  never when a poll brings the same one. `SaveButton` (`dirty`, `loading`) says "Saved" once a save leaves nothing unsaved.
- **Strips and edges, without listeners:** `slide-strip` + `slide-chosen` move one mark by CSS anchors (tabs, `Segmented`; without
  anchors each item has its own), `scroll-edges-x|y` fade the edge with more behind it by a scroll timeline. `QueryState` holds the layout with `Loading` rows (framed outside a panel), not a spinner; a
  detail page passes `pending={<LoadingDetail/>}`. `<summary>` gets its arrow and `<details>` its unrolling from the base layer: no typed arrows.
- **Tables:** `DataTable` doesn't scroll sideways while that can be helped (`useFold.ts`): columns that don't fit leave the row, widest
  `hideBelow` first, then from the right, and stand behind the row's arrow. `detail` replaces that list with everything about the row
  (`PeerTable`), `rowLabel` names the arrow. Row actions have a cell of their own; only a table that still doesn't fit pins them.
- **The way up** from a detail page is `BackLink` (names the place, never "Back"); list pages have no eyebrow. A form's save button ends
  its panel (`Panel footer`).
- **Command palette** (`components/shell/CommandPalette.tsx`, `shell/palette/`): `search.ts` (fuzzy, pure), `entries.ts` (what there is, by
  permission; the settings index loads with it), `health.ts` (findings and metrics: Health's own cached reads, only with `admin.stats.view`), `places.ts` (names of the last places, from `localStorage`). It loads on the first hover of the
  search box or ⌘ press. An action that opens a dialog navigates with a call the page takes with `useCalled(what => …)`.
  `tests/e2e/console-polish.spec.ts`.
- **Shell:** `src/components/shell/*` — permission-filtered rail (collapsible; one `nav-marker` slides to the current entry), top bar (⌘K, health
  badge from `stats.dashboard.severity` for `admin.stats.view`, Sync conflicts button, transfers, cost-alerts bell, user
  menu), session gate (reconnecting state, never
  an endless spinner), initial-password warning (`data-testid="initial-password-warning"`).
- **Setup guide** (`/setup`, own route group `(setup)`: session gate and Step-up dialog, no sidebar; `features/setup`):
  everything shown comes from `setup.guide.get`, one list on the server (`core/src/ops/SetupGuideList.cpp`; the pure view in
  `SetupGuideView.cpp`; state in table `setup_guide`, migration 213; `vh setup guide` shows the same list, `shell/util/setupGuide.cpp`). A new `config.yaml` key fails
  `SetupGuide.EveryKeyOfTheConfigIsSortedOnce` until it is a question, a fact or listed as documentation only.
  `components/shell/SetupGuideNotice.tsx` redirects `/files` there once on a new server (status `new`) and shows one line for
  `offered | started | later`. `preselected` is what is set, or the recommendation on a fresh install, so Continue alone
  never changes a server that was in use. The console sends its `origin` for the passkeys question. Tests:
  `setup-guide.spec.ts` (scripted, runs offline); `provision_e2e_user.sh` dismisses the guide for the other specs.
- **Settings** (`/settings`, `/settings/<group>`; `features/settings`): `groups.ts` puts every section of `schema.ts` in one
  of six groups (Network, Security and sharing, Storage, Connections, Monitoring, Advanced; unknown sections land in
  Advanced). `/settings` is the landing page (search over every setting, one card per group); `/settings/<group>` has a rail
  and that group's `SectionPanel`s. A field with `advanced: true` is behind the section's "Advanced" disclosure, which opens by
  itself for a changed or searched setting. The unsaved edits are one draft for all groups in `draftStore.ts` (outside React:
  they survive a visit to another page, the sidebar's Settings entry counts them, a session reset clears them); `SaveBar` and
  `ReviewDialog` send them as one merge patch. Anchors: `#<section>` and `#setting-<path>`; `/settings#<section>` from before
  (health remedies from core, old links) is redirected to its group by `SettingsPage`. Link other pages straight to
  `/settings/<group>#<section>`. Tests: `groups.test.ts`, `changes.test.ts`, `search.test.ts`, `settings-groups.spec.ts`.
- **Change something step by step** (`/settings/change`, `features/settings/change`; card on the Settings page, whose panels stay
  complete beside it): topics, settings and the words people type are one list on the server (`core/src/ops/SettingsChangeList.cpp`),
  questions about the whole server are the guide's, those about one vault are built in `core/src/ops/SettingsChange.cpp` and saved
  through the vault's own operations. A new guide question fails `SettingsChange.TheListLeadsToEverythingTheGuideAsks` until it has a
  line there. `model.ts` decides the next question and `shell/util/settingsChange.cpp` does the same for `vh setup change`:
  change both, their tests use the same cases. `settings.change.review` says what goes before `save`; undo ids are kept in memory,
  per user. Tests: `settings-change.spec.ts` (scripted, offline; `fixtures/settingsChange.json` is the server's list).
- **Health overview** (`features/health/OverviewPage.tsx`, `overview/`; what all Health pages read is in `state.tsx`, held by
  `HealthShell`, whose header, tabs, inspector and explorer stay while the page changes): a header that says the server's state and folds into a
  bar on scroll (`--p` on the element), up to three findings worst first, seven check rows, up to three pinned trends, a
  folded "N silenced". `checks.ts` (pure, tested) turns one `stats.dashboard.overview` answer, the findings and
  `trash.server.get`'s disk into the rows: severity is always the server's; its `info` reads Idle where nothing happened yet and
  Healthy elsewhere, never Unknown (`cardState`, `statusMark` in `model.ts`). Findings about files on their way (sync, buckets)
  are the Sync row's although the storage card raises them: a new such class goes into `SYNC_CLASSES`. All
  sparklines, pins and the inspector's chart share one 24 h `stats.system.trends` read; `trends/series.ts` names the series and maps a card's metric to its
  series. Pins are `{id: <series key>, variant: 'trend', order}` cards in the account's `dashboard.preferences` (`dashboard.home`); the
  card layouts stored there before are ignored. A finding opens `Inspector.tsx` (lazy) beside the page, in the address as
  `?finding=<class>`; `findings/evidence.ts` reads what capability `health.evidence` adds, loosely, and what isn't sent has no
  heading. When the socket drops, the last readings stay, dimmed, and every state is Unknown. The header shows `uptime_seconds` (the
  `system.health` card's, else `stats.system.health`'s) where the server sends it. Tests: `tests/e2e/health.spec.ts` (scripted, offline; `VAULTHALLA_E2E_SHOTS` keeps pictures).
- **Health pages** (`RuntimePage.tsx` and its four siblings on `PartPage` in `components.tsx`): `pages.ts` (pure, tested) says which
  checks a page is about, its figures (each with a unit and a window) and its sentence. The rest is in `Disclosure`s, whose bodies are
  lazy chunks in `details/` and ask the server only while open; a link to a section's id opens it. The database left Storage:
  `moved.ts` maps `/health/storage#database`, which core's remedies still say, to `/health/database`. No system series records the
  disk's free space, so that figure has a meter.
- **Trend explorer** (`trends/Explorer.tsx`, lazy; `address.ts`, `time.ts`, `moments.ts` pure, tested): any sparkline or trend opens it
  as `?trend=<series key>&range=1h|7d|30d&with=<series key>`. One scale per chart (`TimeSeriesChart` takes one series); the second
  metric has a chart of its own under the same crosshair. Marks come from `health.events.list` (capability `health.evidence`), which
  the server audits per call: asked once per range when somebody opens the explorer, never polled. Without it, the open
  findings' `opened_at` is marked. A `config_changed` event is near in time to every trend (a diamond at the foot, the audit trail's own
  sentence, `by <actor>` where it doesn't say who); `omitted` with that kind says so in the list.
- **Out of `/health`'s first load** (224 of 240 KB; the overview's own budget to keep): the pinned trends with `charts.tsx`
  (`PinsBones` holds their place), the silenced list, `overview/Why.tsx` with `findings/evidence.ts` (part pages and the inspector),
  `findings/{laterCopy,silence,badge}.ts` and `trends/find.ts`. Turbopack keeps a module whole, so what only a later chunk needs gets
  a file of its own.
- **Links to vaults** on Health go through `vaultLinks.ts` (`storage.vault.list`, asked when there is one to show): a vault the account
  may not open is plain text, and its Sync tab needs the owner or `admin.vaults.*.view_stats`.
- **Two vault lists:** where a person picks a vault to work in (Files, Gifts, Shares, the command palette, the identity check of HTTP lanes)
  the console reads `storage.vault.accessible.list` (`features/vaults/reach.ts`); `storage.vault.list` is for administering vaults only.
  `invalidate('storage.vault.list')` drops both. Offline specs that script only the plain list get the other one from it (`scriptedWs.ts`).
- **Why something failed** (capability `diag.failures`): `features/health/failure.ts` + `FailureSaid.tsx` show a `Failure` in the server's words with the
  cause and the message under "Details"; used by a run's details, the failed operations and a vault's "What failed". No code or word is
  copied into the client. null and `unknown` fall back to the message. `typed-failures.spec.ts`.
- **Fixes** (capability `diag.fixes`): `features/health/remedies/` is the block in a finding's details (loaded by `next/dynamic`, so no first
  load carries it): `HealthFinding.fixes`, and for one that is over the answer's `fixed_recently`. The words are core's, the time is the
  browser's (`model.ts`); the button sends `diag.fix.apply`. An event of kind `fix` is a plus in "What happened". Tests:
  `remedies/model.test.ts`, `tests/e2e/diag-rules.spec.ts` (scripted, offline).
- **Drill-down** (capability `health.drilldown`): a point with `min`/`max` gets a band (`trends/band.ts`; only between points that have
  one); `operations_failed` is a count (`Trend.counts`, `COUNTS` in `series.ts`): `parseTrends` adds it up in steps (`binned`), every chart
  draws bars and its number is the sum (`readingOf`). What only the explorer draws is in
  `trends/marks.tsx`, through the chart's `behind` and `over`. The inspector of failed operations shows those bars (`trends/find.ts`), the
  24-hour count where there are none. A `sync_failed` event with a `run_id` is marked on every trend and links
  to `/vaults/<id>/sync?run=<run_id>`. A finding's subject with `record_id` links to `/health/activity#failure-<source>-<id>`.
- **Sync runs** (`features/vaults/sync/runs`, lazy, same capability): the strip on a vault's Sync tab (local vaults, too) from
  `stats.vault.sync.runs`, 50 a page, `?run=<id>` opens one. `model.ts` says what a run reads as: running or pending without a sign of life
  for five minutes is "No sign of life". Tests: `sync-runs.spec.ts`.
- **Server texts**: a sync's or operation's error goes through `lib/plainError.ts` (log marks and provider XML off), a run's reason
  through `stopText` (request limits). `vaults/sync/status.ts` says why a sync status is what it is. Trend readings carry the end of their
  step: `parseTrends` clamps them to now.
- **A vault's page** (`features/vaults/overview`, `VaultOverview.tsx`) is the same quiet form as Health's overview and is made of its parts
  (`health/overview`: `CheckLine`, `FindingList`, `SidePanel`, `useResolved`, `LiveMarker`; `health/Readings.tsx`, `health/beside.ts`).
  `checks.ts` (pure, tested) turns the `stats.vault.*` answers into six rows and the answer line; a row is left out when its reads are
  refused. The sync row also reads `troubles.ts`, which every account may see. Findings are those with the vault among their `subjects`. Every
  other figure is in a row's details (`CheckPanel.tsx`, lazy); charts are behind the Trends fold (`VaultTrends.tsx`, lazy, `#trends`).
- **Nothing moves while a vault's page loads:** the header grows as its answers come, so what is below it is put down two animation frames
  after it stands (`overview/settled.ts`); the Sync tab's panels mount out of sight (laid out, so that what unfolds knows its height) and appear together (`sync/quiet.ts`). Both wait at
  most 1.5-2 s. Measured by `tests/e2e/vault-quiet.spec.ts` (below 0.02).
- **Around this time**: what `health.events.list` tells of a stretch of time is `trends/Happened.tsx`, below a trend and, for the hour before
  a finding opened, in its details. The server audits the read: asked once, never polled.
- **Living header** (`overview/LivingGate.tsx`, lazy after idle; `gateLight.ts` has the states and the shader): WebGL light over
  `midnight-gate.webp`, whose ring position the shader knows: new art needs new numbers there. At most 30 pictures a second at
  one pixel per CSS pixel; none while scrolling, folded, hidden, in a window that isn't in use, unreachable or under reduced motion (`data-living`). Tests of
  all three: `tests/e2e/health-pages.spec.ts` (scripted, offline).
- **Health findings** (#483, `features/health/findings`, details in `health-findings.md`): the top bar health badge counts
  the unattended findings only; the overview's findings carry their state and, for `can_manage` accounts, Acknowledge /
  Silence / Turn back on (`useFindingActions`, shared with the inspector). The badge and every health view share one
  `health.subscribe` (`push.ts`) and stop polling the findings while it holds. `lib/hello.ts` `useHelloCapability` is the shared
  `meta.hello` capability read.
- **Cost-alerts bell** (`features/cost/NotificationsBell.tsx`, super admins only): `pricing.notifications.list`
  `{limit: 8, include_acknowledged: false}` every 60 s (paused in hidden tabs). The badge count (capped "9+") and tone
  come from the response's `summary` (`open_count`, `worst_severity`), which core computes over every open alert in
  scope, never from the shown rows (#172); "View all N alerts" links to `/cost#budget-alerts` when more are open. The
  cost page's alert list (`useNotifications`, limit 50, optional acknowledged rows) is separate.
- **Features:** `src/features/<area>/*`; route files in `src/app/**/page.tsx` are thin and render a feature
  component. Areas: `files` (FileBrowser over an `FsSource` adapter — vault or share — with capability-driven UI,
  URL-addressed paths, virtualized list/grid, transfer manager), `shares`, `share` (anonymous recipient page), `lockbox` (anonymous sealed-request page, `.claude/context/lockbox.md`), `lockboxes` (console page `/lockboxes` and the console opener: key wrap in `features/lockboxes/wrap.ts`),
  `health`, `vaults`, `access`, `account`, `credentials`, `cost`, `gateway`, `notifications`, `settings`, `auth`,
  `syncConflicts`, `recovery`, `devices`, `peers`, `mirrors`.

### Narrow windows and fingers

- Below 1024 pixels the page is at most about 480 wide beside the rail (768) or 360 without it (390), so a layout in columns starts at
  `lg:`, not `md:`. `hideBelow` in `DataTable` looks at the window; the table itself folds by the room it has.
- `globals.css` ends with the rules for both, so that no page pays for them in script: with a coarse pointer every `press` button, menu
  entry, field and icon button is at least 40 pixels (fields 16 px text, or iOS zooms); below `lg` a `truncate` in `main` wraps, except
  in rows of a fixed height (`role=option`, `role=tree`), badges and menu buttons; and `main` gets room under it while a toast stands.
- `tests/e2e/narrow.spec.ts` opens every page at 390 and 768 and fails on overflow, cut-off text and controls that are covered or out of
  reach. A new page goes into its `PAGES`, with its answers in `fixtures/narrow.json`.

## Server-owned ws contract

- The daemon's usage module (`core/usage`: `WsCommandUsage` book, operation catalog) defines the ws commands;
  `vh_usage --json` publishes them (`build/core/usage.json`).
- `web/src/util/generated/wsContract.{json,ts}` is generated from it: `python3 tools/contracts/ws_contract.py --write
  --vh-usage build/core/vh_usage`. Never edit by hand. `web/src/util/wsContractCheck.ts` type-checks
  `WebSocketCommandMap` against it, naming each mismatch in `pnpm typecheck` output (payloads deep, responses by
  top-level member: nested models are typed in `WsModels` but not compared with the web's own model classes).
- **Models (contract_version 2; 3 adds `protocol`, `capabilities`, `envelope.error_codes`):** `models[]` (name → fields, `models_hash`) holds every named shape the book
  references (170: users and roles, vaults, fs entries, shares, stats, recovery, upstream, S3 gateway, pricing,
  settings sections ...), declared in `core/usage/src/contract/models/<area>.cpp`. Fields may carry `one_of` (a union
  spelled out), `values` (map objects), `element` (array element shape) and `partial` (a merge-patch payload such as
  `settings.update`); `response_model` names a command whose `data` is one model. `ContractModels.*`
  (`core/tests/unit/contract/models_<area>.cpp` + `core/tests/helpers/contract_model_check.hpp`) serializes seeded
  instances with the real serializers and fails on an undeclared key, a missing required one, a wrong JSON type or
  enum value, or a declared field no instance produces. `UsageContract.UnionsObjectsAndArraysAreSpelledOut` fails on
  an unspelled union or a shapeless object outside `opaqueObjects()` (free-form user/operator JSON only, each with
  its reason). The generated TS has `WsModels` and `WsPartial`.
- The book covers every command the daemon registers (229; `UsageContract.EveryRegisteredWsCommandHasABookEntry` and
  `test_ws_contract.py` fail on a registered command without an entry; an explicit, reasoned allowlist exists and is
  empty), so `COMMAND_TIMEOUTS` is just the server-declared `WS_CONTRACT_TIMEOUTS`. That table is in every route's
  first load, so the generator lists only commands whose timeout differs from the common one and emits that one as
  `WS_CONTRACT_DEFAULT_TIMEOUT_MS` (`commandTimeout` falls back to it): a new command at the common timeout adds
  nothing to `/login`.
- Drift fails the meson test `ws_contract_drift` and `tools/contracts/test_ws_contract.py` (which also checks every
  book command is registered in core and typed in the web map). A breaking change to the ws surface (protocol policy:
  `docs/reference/ws-protocol.md`) fails the meson test `protocol_compat` and `tools/contracts/test_protocol_compat.py`
  until `kProtocolVersion` is bumped and its baseline frozen (`core/usage/protocol/v<N>.json`, `protocol_compat.py
  --write`).
- **Refusals:** each command lists `refusal_kinds` (`denied`, `not_found`, `invalid`, `conflict` as data.code;
  `unauthorized` = status UNAUTHORIZED; `error` = no code by design) and `confirmations` (`{code, accept_field,
  description}`: the NeedsConfirmation codes and the payload member, dotted, a resend sets; e.g. `encryption_waiver`
  → `accept_encryption_waiver`, `upstream_adoption` → `provision.accept_adoption`). `refusal_codes` stays their
  union for older consumers. `WS_CONTRACT_CONFIRMATIONS` in the generated TS mirrors them. fs/share/pricing/email/
  settings/S3 gateway/vault/dashboard refusals are typed (`untyped_refusals` is left only on `fs.entry.copy` quota
  exhaustion and `fs.upload.finish` final-move failure); message texts are unchanged, so `DENIED_TEXT` in
  `lib/ws/errors.ts` only matters for older daemons. `UsageContract.RefusalsSplitGenericKindsFromConfirmations`
  keeps kinds and confirmations apart and checks every `accept_field` against the payload.
- **Envelope:** `envelope` in the snapshot documents the frames. Request `{command, payload?, requestId?, token?}`
  (a payload command without `payload` reads `{}`); answer `{command: "<cmd>.response", status: OK | ERROR |
  UNAUTHORIZED, requestId?, data?, error?}`, `data` omitted when empty (read as `{}`); internal faults answer the
  request's own command as ERROR without a code (never `UNKNOWN` / `Unknown.response`); an unroutable frame gets
  `{command: "error", status: "parse_error", error, message, requestId?}` (`message` kept for old clients).
  `core/include/protocols/ws/Envelope.hpp` + `WsEnvelope.*` tests.
- `meta.contract.get` (signed-in sessions only; no pre-login build fingerprinting) returns `{contract_version,
  contract_hash, ws_hash, models_hash}`. The console checks `ws_hash` after login/refresh and on reconnects of a signed-in page,
  and shows one "server was upgraded, reload" notice per server contract.
- `meta.hello` (where `meta.contract.get` is allowed: signed-in web, devices, pairing-only) is the protocol handshake for clients released on their own schedule (Desktop): server
  version, negotiated protocol version, capabilities, registered commands, contract identity
  (`docs/reference/ws-protocol.md`). The generated TS exports `WS_PROTOCOL_VERSION`, `WS_PROTOCOL_MIN` and
  `WS_CAPABILITIES`; the console itself still checks the contract with `meta.contract.get`. It sends `meta.hello`
  (`{client: {name: 'Vaulthalla Web'}}`, no protocol range, so the session keeps the server's minimum as before) only
  to read capabilities, cached 10 min, from the lazy upload chunk (`features/files/upload/resumable.ts`). Share
  sessions may not say hello.

## Buckets of a vault (settings `#remote-storage`)

`features/vaults/settings/RemoteStoragePanel.tsx` (`next/dynamic` from `VaultSettings`) is the shell; its pieces are in
`features/vaults/buckets/`, the pure rules in `models/bucketRules.ts` (unit-tested;
`models/vaultBuckets.ts` is the small part every vault page loads). People read "bucket", never "remote".
- `vault.remote.list` (`useBuckets`: 5 s while a bucket fills or is removed, else 30 s) feeds one `BucketCard` per bucket. One
  bucket: Pause/Resume, "Add a bucket…" and "Detach bucket…" (`vault.remote.detach`, typed name). Several: also Sync now
  (`storage.vault.sync {remote_id}`), Settings (tier, read order: `vault.remote.set`) and Remove…; no detach, no
  single-bucket form (`BucketForm`), no event-sync panel.
- `AddBucketDialog`: `knownAddRefusal` first, then `vault.remote.add` without `start` (estimate) and with it.
  `RemoveBucketDialog`: `vault.remote.remove` without `confirm` is a query keyed by the two choices, `removalProblems` puts
  its blockers in words. `BucketPicker` (shared with attach) lists `upstream.bucket.list` for admin credentials, else takes a
  name; "add a credential" goes to `/credentials/new?vault=<id>`, which returns with `?add_bucket=1&api_key_id&bucket`.
- `BucketRefusal` maps codes with `bucketRefusal`; its unit test fails when the contract gets a code of `vault.remote.add`,
  `set` or `remove` without words here.
- Changing anything needs vault edit plus `admin.keys.encryption.rotate` (`useCanManageBuckets`). Access is shown with the
  command that lifts it: there is no ws command for it, nor for renaming a bucket.
- Attach, detach and removal run in the daemon: `vault.remote.status` is polled every 3 s only while one runs
  (`models/vaultRemote.ts` `isRunning`). A removal is a `detach` row with `removal`. While one is unfinished: phase, `Meter`
  (null ratio while unknown), last error, abort (typed name), Resume when failed; add and remove are off.
- Elsewhere use `vaultBuckets(vault)` / `hasSeveralBuckets(vault)`, not `vault.bucket`: rows of `storage.vault.list` carry
  `remotes` without provider, access or fill. `BucketSyncList` shows each bucket's sync in the overview's Sync details and on the sync page.
- No copy mentions the managed service (claims lint). `tests/e2e/buckets.spec.ts` scripts all of it offline.

## Managed storage (`/managed-storage`)

`features/managedStorage`: every sentence in `copy.ts` (neutral "Managed storage" until launch; the claims lint reads
it), pure helpers in `model.ts` (`model.test.ts`), reads in `queries.ts` (`cloud.storage.status`, 30 s, 3 s while a
vault uploads or becomes local; the `meta.hello` capability `cloud.storage.managed_remotes`), the page
(`ManagedStoragePage.tsx`: plan sentence, usage meter against the quota with this server's own figure, the standing
policy for new vaults (on, off or suspended), the ended confirmation, the offer banner, each vault's switch; off on a
vault with a bucket types the name), and `NewVaultSwitch.tsx` for `NewVaultPage`. Turning anything on in the console
only asks: the server answers with a pending request, shown as "Requested, waiting for approval" with its
`vh cloud storage approve <id>` and `vh cloud storage cancel <id>` commands. A paired device can also approve or
cancel using its registered key. The shell's nav signal is `signal.ts` (kept tiny: it is in every
route's first load; shown to cloud viewers once storage is `available` or the server is `linked`, since the page also
holds the relay switch). Keys, endpoints, bucket names and providers are never shown.

**Relay for web browsers** (`features/cloudRelay`, design/cloud/relay.md "The switch"): `RelayPanel.tsx`, `next/dynamic`
from `ManagedStoragePage` and mounted only when `meta.hello` lists `cloud.relay` (the same cached hello query,
`useHelloCapability` in `queries.ts`) for super admins or `admin.cloud.view` (the server's status rule).
`cloud.relay.status` every 30 s (5 s while `connecting`); the state in words with a tone, the last error (backoff,
waiting, stopped), "Switched on by X on DATE" (the server keeps who switched it on, not who switched it off), open /
accepted / refused streams. Super admins get the switch: `confirm()`, then `cloud.relay.enable` (the device.trust
step-up through the shell's dialog) or `.disable`, whose answer replaces the cached status; off on a `not_linked` server;
"Try again" on `stopped` resends enable (no step-up: it is already on). Every sentence is in `copy.ts`; the device
pages' words in `labels.ts` (small, in `/devices`' first load). Until the service opens nothing names it (claims lint,
as `managedStorage/copy.ts`): "the relay your account provides", "Web browser (relay)"; `copy.test.ts` checks it.

## Live sync (`sync.progress`)

`features/vaults/progress/*`, route `/sync` (every vault with a bucket the account may follow) and the same panels on a
vault's Sync & cost tab. Rules and wording: `design/sync/progress.md`; everything pure is in `model.ts` (`model.test.ts`).
- **One subscription** over all vaults (`push.ts`), held by `NavSync` for as long as the shell is mounted; events go into
  the cached `sync.progress.get` answer. That command is only sent when the server refuses the subscription (pages every
  5 s, the sign alone every 60 s). `useVaultProgress(id)` picks one vault out of it.
- **The nav entry:** `NavSync` loads after the page (only with the capability) and writes `components/shell/syncSignal.ts`;
  `useVisibleNav` shows Sync while there is a vault to see and passes on its `sign`. `SyncIcon` draws the dot (moving) or
  the exclamation mark (failed or stuck). Keep all of it out of the first load: `/files` has no room.

## Sync conflicts (#187)

`features/syncConflicts/*`, route `/sync-conflicts`. Open conflicts recorded under the remote `ask` policy, only in
vaults where the account holds `vault.sync.action.resolve_conflicts` (core filters; resolving also needs filesystem
Overwrite, reported per row as `can_overwrite`).
- **One poller:** `summary.ts` `useSyncConflictSummary()` reads `sync.conflicts.summary` every 60 s (paused in hidden
  tabs; stops on denied/"Unknown command"). The top-bar `SyncConflictsButton` (count badge capped "9+",
  `data-testid="sync-conflicts-button"`) and the System → "Sync conflicts" nav item (`NavItem.shownWhen:
  'syncConflicts'`, filtered in `useVisibleNav`, so rail, mobile nav and ⌘K agree) both hide while the total is 0 or
  the query fails.
- **Page:** `sync.conflicts.list {vault_id?}` in a DataTable with checkboxes + select-all (rows without Overwrite
  can't be selected), a vault filter from the summary's vaults (only vaults with conflicts), per-row and bulk Keep
  local / Keep remote (bulk behind `confirm()`), and a results panel listing every item that was not resolved with
  its status and message (`sync.conflicts.resolve` is per item; batches over 500 ids are split client-side; 10 min
  client timeout). Lists and summary are invalidated after every resolve.
- **Preview sheet** (`ConflictSheet`, lazy): metadata comparison (size, modified, hash, type, ETag, encrypted in
  bucket) always; images/video/audio side by side (local `src=/download/conflict?conflict_id&side=local`, remote
  fetched once into a Blob/object URL); text/markdown as an aligned side-by-side line diff (`lineDiff.ts`, Myers with
  common prefix/suffix trimming, gives up past 1000 differing lines; `TextDiff` is its own lazy chunk) when both sides
  are ≤ 2 MiB and strict UTF-8; other types metadata only. The remote side is metered: it loads with the sheet only
  when ≤ 2 MiB, larger copies need a "Load the bucket copy" click, and anything over the daemon's 32 MiB cap is not
  requested. 409/413/503 from the lane become messages.

## Paired devices (`features/devices`)

Vaulthalla Desktop pairing over ws `device.*` (typed in `WebSocketCommandMap`, `models/device.ts`; protocol
`docs/pairing.md` in vaulthalla/desktop, daemon side in architecture.md "Device listener and pairing"). No new
permission bits (D3): any signed-in user, super-admin parts gated with `useCan({superAdmin: true})`.
- **Routes:** `/devices` (nav item "Devices" in the first section, everyone; also "Your devices" in the user menu) and
  `/devices/all` (super admins; `DevicesShell` shows the `LinkTabs` only to them, others get the typed denied state).
  `DevicesShell` (route layout) owns the header's **Pair a device** button and the dialog (`useOpenPairing()` for the
  empty state). Settings shows `device_server` as `managedAt` `/devices/all#remote-connections`, so the generic
  editor never writes that section.
- **Tables** (`DeviceTable`): `device.list {}` / `{all: true}` (owner column), revoked rows behind "Show revoked",
  rename (`RenameDeviceDialog`, lazy), revoke behind `confirm()` ("This Mac loses access immediately and must pair
  again"), short device id (12 hex) with a copy-all button. Every change invalidates `device.list`.
- **Pair dialog** (`PairDeviceDialog`, `next/dynamic`, mounted only while open): sends `device.pairing.open` on
  mount and polls `device.pairing.pending` every 2 s (`refetchInterval`, paused in hidden tabs) while the window is
  open. Each request shows name, platform, app version, source IP, short device id and its three `code_choices` as
  large "482 913" buttons; a click sends `device.pairing.approve {request_id, code}` (digits only). Outcomes:
  success → "Paired" view + `device.list` refresh; `invalid` → "That code didn't match, so the request was declined.
  Start pairing again on the Mac."; `not_found` → expired. Deny sends `device.pairing.deny`. Countdown from the
  window's `expires_at` against the node's clock: open and pending carry `server_time`, and the dialog keeps the
  offset from the latest answer (never the browser's clock alone); a pending answer with `window: null` (or the
  countdown reaching 0) shows "Open again". `conflict` on open → plain "someone else is pairing" state with the daemon's text and Try again.
  **`device.pairing.close {}` is sent on unmount only if this dialog opened the window and it hasn't expired** (the
  daemon closes only the caller's own window without `any`; a dialog that got `conflict` has none); the close is
  deferred one tick so React's dev double-invoke keeps the window. The instructions show `host:port` with the `port`
  from `device.pairing.open` and warn when its `remote` is off (any user; super admins get a link to turn it on and,
  from `device.remote.status`, a warning when the listener isn't listening). With `device.endpoints` the open also
  carries `endpoints` + `server_spki_sha256` (transfer-protocol.md §1.2): the dialog lists the candidates
  (`pair-endpoint`, IPv6 bracketed, copy-all) and an "Open in Vaulthalla Desktop" link
  `vaulthalla://pair?node=&spki=&endpoints=` (`pairLink.ts`; node omitted while the open carries no `node_id`; list
  percent-encoded), and warns everyone when `endpoints.listening` is false. Until the contract is regenerated these
  members are read through `readPairingBootstrap`, a narrow guard.
- **Relay-paired browsers** (design/cloud/relay.md): a pending request with `via: relay` reads "Web browser (relay)",
  says it will be read-only and asks which code the browser shows (the instructions add that a browser is paired from
  the account's web page while the relay is on); a device with `paired_via:
  relay` gets a Read-only badge in the name cell (shown at every width), that label in the Platform column and "This
  browser" in the revoke confirmation. Decided by `via` / `paired_via`, never the platform string.
- **Remote connections** (`RemoteConnectionsCard`, `/devices/all#remote-connections`): `device.remote.status` (30 s
  poll) → status badge, bind address, port (always the daemon's, never a console constant), connections, bind error,
  server key fingerprint (grouped, copyable); `Switch` → `confirm()` → `device.remote.enable|disable`, whose answer
  replaces the cached status.

## Linked servers (`features/peers`, `/linked-servers`)

The server link (design/peers/link.md, "Three ways to drive it": the web console) for super admins, with the same
operations as `vh peer`. Shipped on (the `peers.experimental` switch, `peer.status` and the console's "unavailable"
state went on 2026-11-27):
- **Nav:** System › "Linked servers", `requires: {superAdmin}`. Opening the URL as anyone else: the typed denied state,
  and no `peer.*` is sent.
- **Gate and tabs** (`Gate.tsx`): `PeersGate` (the denial for anyone but a super admin) wraps every page under
  `/linked-servers`; `PeersTabs` links Servers (`/linked-servers`) and Mirrored vaults (`/linked-servers/mirrors`).
- **Page** (`LinkedServersPage.tsx`): heading, price-only and full trust, Accept a link and Link a server.
  PeerTable offers address-only introductions, low-trust pairing suggestions and pinned upgrades. `peer.list {all: true}` every 15 s in `PeerTable` (unlinked rows behind "Show unlinked"): name, health
  (`model.ts` `healthText`: Connected with since / who dialled / round trip / version, "other protocol" as a warning,
  Not connected with the last error and next try, unknown while nothing is known, never healthy by guess), node id
  (12 characters), key (16 hex, copy the full one), "Code compared by" (`compared_by`: "A person" or "Desktop", from the
  channel of the call that made the link, never from whether a key was pinned), version, linked date. Rename
  (`RenamePeerDialog`, lazy, `peer.rename {peer: id}`) and Unlink (`confirm()` saying the other server keeps nothing it
  can use to reconnect, that it is told, and that linking again takes a new pairing; `peer.unlink {peer: id}`).
- **Accept a link** (`AcceptLinkDialog`, `next/dynamic`, mounted while open): `peer.pairing.open` on mount (this server's
  name, key grouped and copyable, advertised addresses, countdown by `server_time` like device pairing; remote
  connections off → a warning with a link to `/devices/all#remote-connections`), `peer.pairing.pending` every 2 s,
  each request with name, version, source IP, node id, full key, trust level and its three codes. A click sends
  `peer.pairing.approve {request_id, code, trust}` (device.trust step-up through `models/stepUp.ts` `stepUpAction`); `invalid` = wrong code, declined; `not_found` =
  expired; Deny = `peer.pairing.deny`. `conflict` on open (another pairing window, device or server) is explained and
  never closed. `peer.pairing.close` on unmount only if this dialog opened the window and it is still open (the server
  closes it on approval).
- **Link a server** (`LinkServerDialog`, `next/dynamic`): Address (host, host:port, [v6], [v6]:port or bare v6, as
  `peer::parseAddress`; `model.ts` `parseLinkTarget`), Port (default: this server's own device listener port from
  `device.remote.status`, as `vh peer link` assumes), optional key (`parseFingerprint`: 64 hex, spaces and colons
  allowed; it becomes `expect_spki`). `peer.link.start` (step-up), then `peer.link.status` every 1.5 s: connecting →
  awaiting_approval (the code, large, "click this code on this server's request", and the other server's key) →
  linked / denied / expired / failed (the attempt's own error) / cancelled. Cancel = `peer.link.cancel`; closing the
  dialog while it runs cancels it too.
- **Refusals** are shown with the server's words and their `data.code` (`parts.tsx` `PeerError`), never swallowed.
- Common labels are in `copy.ts`; `copy.test.ts` keeps any mention of mirroring, syncing or backups out of it except
  the one purpose sentence (the mirror pages' words live in `features/mirrors/copy.ts`). Pure helpers in `model.ts` (`model.test.ts`). `tests/e2e/peers.spec.ts` scripts `peer.*`,
  `device.remote.status` and `auth.stepup.*` (offline or against a daemon): switched off, not a super admin, list
  health / rename / unlink, a refusal's code, accept (wrong code, step-up, link), conflict, link (validation, payload,
  step-up, code, outcome), failure, cancel on close, API suggestions without auto-dial, per-link consent on a narrow screen and pinned upgrades; screenshots at 1280 and 390 px.

## Mirrored vaults (`features/mirrors`, `/linked-servers/mirrors`)

The server mirror (design/peers/mirror.md) as `vh mirror` offers it, for super admins behind the same `PeersGate`.
- **List** (`MirroredVaultsPage.tsx`, `MirrorTable.tsx`): `mirror.list` every 15 s, `peer.list {all: true}` (the Servers
  tab's cache entry) for names and link health, `mirror.held.list {}` for open held counts per vault. Columns: vault,
  other server, this server's role (`ROLE_TEXT`), state with its sentence (`statusText`: live, first copy, read-only
  when the link is down (never healthy by guess), paused, diverged, expired, stopped, switching, replaced as the core
  (`rejoining`), both took over (`forked`), took over (a core whose take over waits for the old core), the core deleting it
  with the date and what happens to the copy, orphaned, detached, the start's steps; a stop reason without words is
  shown as its code), position (`positionText`: last change, confirmed through, unconfirmed count on the core), held.
  A start whose vault doesn't exist here yet is cancelled from its row by offer (`cancelTarget`). **Offers**
  (`OffersPanel.tsx`, `mirror.pending`, shown while any wait): size, files, owner there, the access granted here,
  versions, expiry; Accept / Decline behind `confirm()`. **Mirror a vault** (`AddMirrorDialog`, lazy): vaults not
  mirrored yet (`offerable`) and linked servers; `mirror.add` (keys step-up, named "Give a linked server this vault’s
  keys" by `models/stepUp.ts`). **Per linked server** (`LinkSettingsDialog`, lazy): `mirror.accept_all.set` /
  `mirror.keep_removed.set`; no read exists, so each starts unchosen and shows what the answer set. **Opaque copies**
  (#554, `features/mirrors/opaque/`, `opaque-mirror.md` "Surfaces"): the panel and both dialogs (Offer an opaque copy,
  End copy) are `next/dynamic`; the mirrors routes import only `opaque/links.ts` statically (`openLinks` through
  `queries.ts`, and `OPAQUE_OFFER_LABEL` on the list page), never `opaque/model` or `opaque/copy`.
- **A vault** (`MirrorDetailPage.tsx`, `/linked-servers/mirrors/[vaultId]`): `mirror.get` (5 s while starting or
  switching, else 15 s); on the mirror side also `mirror.detach.preview` (changes nothing) for pending changes,
  first-copy progress (`Meter`), digest and missing files. The advice line (`adviceFor`, `data-testid="mirror-advice"`)
  is the server's `advice` when mirror.get carries one, else the console's own from the role and state (the wording
  follows `vh mirror info`); the held count is added either way.
  Actions by `actionsFor` (and the preview's first-copy flag): core live → Switch, End (`EndMirrorDialog`: leave the copy orphaned, the default, or ask to
  remove it; data.destroy step-up, "End a vault’s mirror"); mirror → Switch (live), Resync (diverged / expired /
  stopped; `confirm()`, disabled while the link is down), Detach (`DetachDialog`: the preview's pending, held and
  missing files with a copy-all, owner, the vault's name typed as `confirm_name`), Versions (`VersionsDialog`:
  `mirror.versions.set`, blank limits = the server's defaults; no read exists); orphaned → Detach, Remove (typed name);
  mirror (first copy finished, not diverged or starting) → Take over (`TakeoverDialog`: what it does, the warning that the
  old core may hold changes this server never received, the preview's pending and missing counts, the vault's name typed
  as `confirm`; data.destroy step-up named "Take over as a vault’s core"; a refusal such as `mirror_core_reachable` shows
  the server's sentence; the answer's `warning` is shown); mirror and orphaned → Detach a copy (`DetachCopyDialog`:
  `mirror.detach.copy {name, owner}`, then `mirror.detach.copy.get` every 1.5 s while running for entries and bytes,
  Cancel (`mirror.detach.copy.cancel`, `confirm()`), the finished job's skipped files with a copy-all); a replaced or
  forked core → Resync, Detach; a core whose take over is open → Detach too;
  a completed mirror never offers cancel (`mirror_detach_required`). Switch (`SwitchDialog`) waits for the outcome and
  says what the old core keeps (`accessText`); `mirror_switch_no_role` shows the server's sentence and a checkbox that
  resends with `accept_no_access`. **Held changes** (`HeldChanges.tsx`): `mirror.held.list {vault_id[, all]}`, the
  change and path, the core's reason in its own words, Retry (live only), Discard (`confirm()`), save the person's
  version (`mirror.held.get`, base64 to a Blob; `too_large` shows `vh mirror save <id>`).
- Refusals use `PeerError` (the server's words and `data.code`). Every sentence is in `copy.ts` (`copy.test.ts`: no
  command names, codes or config names; each confirmation one or two sentences). Pure helpers in `model.ts`
  (`model.test.ts`). `tests/e2e/mirrors.spec.ts` scripts `mirror.*`, `peer.*`, `storage.vault.*` and `auth.stepup.*`
  offline or against a daemon, with screenshots at 1280 and 390 px.

## Vault deletion (#162)

`features/vaults/DeleteVaultDialog.tsx` (lazy, from Settings → Delete vault) is one dialog: it reads
`storage.vault.remove.plan` (re-read on window focus, so a key exported from a terminal clears the warning), shows the
restore and key windows, the S3 upstream choice (keep by default), the key-loss warning with the export command and a
required "I understand" checkbox, then Delete or Delete now (typed name). A vault this server mirrors (`mirror.get` role
core, read while linked servers are on, or a `mirror_copy_choice_required` refusal) asks what happens to the copy on
the other server (`mirror_copy`: leave or remove, no default); a copy held here (role mirror / orphaned) can't be
deleted and the dialog links to its mirror page. `features/vaults/DeletedVaults.tsx` (lazy, Vaults
page, accounts with a vault remove permission) lists `storage.vault.deleted.list` with Restore / Purge now and keeps the
"export this key" warning on records with `upstream_key_at_risk`. Keys are never exported through the browser.

## File previews (renderer registry)

- **The server decides.** Every file entry carries `preview: {kind, renderer, requires, thumbnail, derived?}`
  (`IPreviewPlan` in `models/file.ts`; normalized to `Entry.plan` in `features/files/entries.ts`, `derived` always a
  list). `planOf(entry)` (`preview/plan.ts`, lazy side) falls back to the old MIME rules (server JPEG for `image/*`
  and PDF) only when a daemon sends no plan; `hasThumbnail` asks `/preview/batch` only for `plan.thumbnail`
  entries. `categoryOf` maps renderers to icons (`model` → cube). Path helpers live in `features/files/paths.ts`
  (re-exported by `entries.ts`): the shell's transfer manager imports only those, so `entries.ts` stays out of
  every console route's first-load JS.
- **Capability gate (PreviewSheet).** `requires: 'preview'` needs `caps.preview` (lossy server renders only);
  `requires: 'download'` needs `caps.download` (original bytes: native media, SVG/WebP, text, 3D, derived
  artifacts). Otherwise the sheet shows "Preview not available with this link's permissions" plus metadata and
  never requests original bytes. `caps.edit` (console only) + `FsSource.textSaveUrl` enable text editing.
- **Registry** (`features/files/preview/registry.tsx`): `image` and `svg`/`image-native` ship with the sheet
  (`ImageRenderers.tsx`); `pdf`, `video`/`audio` (`MediaRenderer.tsx`), `text`/`markdown` (`TextRenderer.tsx`) and
  `model:*`/`derived:step-glb` (`ModelRenderer.tsx`) are nested `next/dynamic` chunks under the already-lazy
  `PreviewSheet`. Inside them, CodeMirror (`TextEditor.tsx`, per-extension language chunks), react-markdown
  (`MarkdownView.tsx`) and the 3D engine (`ModelViewer.tsx`, the only module allowed to import `@babylonjs/*`)
  are lazy again. Nothing under `preview/` may be imported statically from `FileBrowser`, `entries.ts`, `FileIcon`
  or the share page (first-load headroom is 0.1 KB on `/files`, 234.9 of 235, and 0.9 KB on `/share`, since hybrid vaults).
  `transfers.ts` is in every page: what only a download needs is in `features/files/download.ts`, loaded on the first one.
- **Files that are in the buckets only** (`Entry.onServer === false`, S3 vaults): a renderer that needs the original bytes is
  preceded by `features/files/server/GetFirst.tsx`, which asks for one byte (that makes the daemon download the whole file)
  and then follows `X-Vaulthalla-On-Server` on `HEAD` (`features/files/onServer.ts`), as nginx gives up on a silent answer
  after 60 s while the daemon goes on. Over 100 MB it asks first. A download from the transfer list waits the same way.
  Refusals are told by the `code` in the body (`fetch_no_space`, `fetch_budget`, `content_archived`).
- **What stays on the server** (`features/files/server/**`, lazy; texts and pure rules in `models/localSpace.ts`):
  `Entry.localSetting` is listed where a setting counts, and its presence is what offers the three settings, one radio group
  (`MenuAction.checked`), in `FilesPage` with `VAULT_EDIT`; `Entry.kept` only for the strategy `cache` (`canFree`). `placeOf` picks
  the mark. While an entry is `leaving`, the listing is asked for again every 20 s. `Setting.tsx` has the two settings that need
  no job. `ServerSpaceDialog` asks for the report, then runs the items one after the other
  (`run.ts`), since the daemon has one job per vault. `JobProgress` shows the job there and in the vault settings
  (`ServerSpacePanel`). Say "on this server", never "offline" or "downloaded": Finder's "Keep Downloaded" is about a Mac.
  Spec: `tests/e2e/server-space.spec.ts` (offline, scripted).
- **The trash** (`features/trash/**`, lazy; words and pure rules in `models/trash.ts`; `trash.md`): `TrashSheet` from the
  Files toolbar (`FsSource` only), `TrashPanel` in the vault settings. `trash.empty` and a shorter `trash.keep.set` are sent
  without `confirm` first: the daemon's own question (`trash_empty`, `trash_keep_less`) is what the dialog shows
  (`confirmed.ts`). The delete question says how long the file waits (`source.trashText`). Spec: `tests/e2e/trash.spec.ts`.
- **HTTP per renderer** (all same-origin with the cookie; `FsSource` builds the URLs, `share=1&path=` on links):
  image `GET /preview?size=1024`; PDF `GET /preview?page=N&size=1536|2048` → blob URL, page count from
  `X-Vaulthalla-Page-Count`; SVG/WebP/video/audio `src=/download/content?disposition=inline` (Range is the
  browser's); media error → `HEAD` the same URL to tell refusals from codecs; a video whose metadata loads with
  `videoWidth === 0` (HEVC in Chrome/Firefox plays the sound only) gets a non-blocking "No picture?" hint with the same
  conversion; video and camera RAW thumbnails need no client code (the plan says `thumbnail: true`, the server
  renders the poster / RAW still); "Convert for playback" polls
  `GET /preview/derived?kind=transcode-*` with `Range: bytes=0-0` (202 + Retry-After backoff, 503
  `converter_unavailable`, 422 `reason`); 3D `GET /download/content` (≤ 512 MiB, streamed progress) or
  `/preview/derived?kind=model-glb` for STEP, glTF/OBJ side files resolved to sibling paths (never above the vault
  or share root; ≤ 256 files and 512 MiB with the model, aborted when the viewer closes). Babylon itself never
  fetches: OBJ `mtllib`/MTL texture statements are rewritten to object URLs or removed (`model/scan.ts`, matching
  Babylon's own tokenisation and text decoding), and `model/urlGate.ts` gates every Babylon URL hook
  (`Tools.PreprocessUrl`, `ScriptPreprocessUrl`, `WebRequest.CustomRequestModifiers`) to `data:` plus URLs the
  viewer registered; text `GET /download/content` with `cache: 'no-store'` (≤ 2 MiB, no NUL, strict UTF-8) and the
  `ETag`, saved with `PUT /upload/text` + `If-Match` (412 → conflict dialog: reload / overwrite against the current
  ETag / copy; 403 → read-only).
- **Keys and unsaved work.** The sheet's ←/→ file navigation ignores keys owned by inputs, editors, media and
  canvases; PDF pages use PageUp/PageDown. Renderers report unsaved edits through `setDirty`; the sheet confirms
  before switching files or closing, and the text renderer adds a `beforeunload` guard.
- Media elements are released on switch/close (pause, remove `src`, `load()`), so the ranged connection closes.

## File recovery (`features/recovery`)

Typed ws `recovery.*` / `vault.recovery.*` (`models/recovery.ts`, `RECOVERY_CODES` = the `NeedsConfirmation` codes of
`core/include/ops/Recovery.hpp`); every piece is a `next/dynamic` import (no SSR), so it stays out of route budgets.
- **History sheet** (`RecoveryHistorySheet`): FileBrowser's `onRecoveryHistory` ("Recovery history…" context-menu
  item, passed only by `FilesPage`, never by share pages) and PreviewSheet's **History** button. Grouped by backend,
  "Check provider for versions" (`refresh_provider`), snapshot create (mode local_snapshots), point delete, Restore…
  with an alternate destination, and the folder point-in-time form (shown for every folder; ops refuses it in local
  vaults).
- **Restore preview** (`RestorePreviewDialog`): plan items/counts/consistency note/estimate/blockers; typed `RESTORE`
  when anything is overwritten or removed; separate unverified acknowledgement; `recovery_plan_expired` re-plans and
  shows the fresh plan before anything runs.
- **Vault settings → Recovery** (`RecoveryPanel`, mounted by `VaultSettings`): mode, provider state, snapshots, local
  versioning, backlog, retained keys, cost alert, suspend. `update.ts` `sendRecoveryUpdate` asks for retention
  shortening / bucket adoption and resends; disclosure/unpriced go to `DisclosureDialog` (every acknowledgement ticked,
  re-fetched when the token expired or the figures changed).
- **Costs:** `RecoveryCostPanel` under the sync policy form on **Vault → Sync & cost** (`VaultSync`, anchor
  `#recovery-costs`); the Cost page's `ProviderVersioningCard` only links to each S3 vault's panel (estimates are never
  summed). Unknown money renders "not estimated"/"cannot be estimated", never $0.00 (`costParts.tsx`).

## Routes

`/login`, `/files/[vaultId]/[...path]`, `/shares`, `/vaults` (+ `/new`, `/[id]` tabs: overview, access, shares,
sync, gateway, settings), `/users` (+ `/new`, `/[name]`), `/groups`, `/roles` (+ `/new?type=`, `/[type]/[id]`),
`/credentials` (+ `/new`, `/[id]`), `/cost`, `/s3-gateway`, `/health` (+ runtime, filesystem, storage, database, activity),
`/notifications`, `/settings`, `/sync`, `/sync-conflicts`, `/account`, `/devices` (+ `/all`), `/linked-servers` (+ `/mirrors`,
`/mirrors/[vaultId]`; super admins), `/share/[token]/[...path]` (public, no shell). Old URLs (`/fs`,
`/dashboard/*`, `/api-keys/*`, `/pricing-budget`, `/operator-email`, `/users/add`, `/vaults/:id/edit|assign`,
`/roles/admin|vault/*`) redirect (`next.config.ts`).

## Performance gate

`pnpm budgets` (`bin/check-budgets.mjs` + `perf-budgets.json`) measures first-load JS per route (gzip; root chunks +
layout/page entry chunks; dynamic imports and legacy polyfills excluded) from the production build and fails over
budget. CI runs it after `pnpm build` (hard gate); `tools/dev/verify.sh web` runs it with `VERIFY_WEB_BUILD=1`.
Next 16 + React 19 alone are ~143 KB. Keep dialogs/editors/charts/menus behind `next/dynamic` or lazy primitives.
The same script fails if Babylon.js code (content markers `BABYLON.`, `ArcRotateCamera`, `babylonjs.com`,
`@babylonjs/core/`) lands in any route's first load, and budgets the 3D model viewer's lazy chunks separately
(`lazy.modelViewer`: the `next/dynamic` group of the chunk carrying the `vh-model-viewer` marker, ~282 KB on open;
`lazy.modelViewerReachable`: everything it can load on demand, an over-counting ceiling). Babylon is imported only
in `features/files/preview/ModelViewer.tsx` and `preview/model/**`; Draco/meshopt decoders are bundled (Draco's
wasm + wrapper emitted to `/_next/static/media` via `new URL(..., import.meta.url)`), never fetched from a CDN.

## Wiring and env

- `middleware.ts` makes no upstream call: public paths (`/login`, `/share`, static files) pass; any other path
  needs a non-empty `refresh` cookie or it redirects to `/login?next=<path+query>`. Whether the cookie is still valid
  is decided by the websocket session gate (`SessionGate` → `auth.refresh`): a refusal sends the user to
  `/login?next=…`, while an unreachable daemon shows the reconnect state, never the login page. Pages carry no data
  (everything loads over the socket after the gate), so the presence check is all the middleware needs. Until #171
  it verified the cookie against the daemon's `GET /auth/session` on each document load, which cost a ~0.57 s Argon2
  verify per page; that path (`src/lib/server/authCheck.ts`, `/api/auth/session`) is gone. The daemon's
  `GET /auth/session` itself still exists. Guard: console e2e "middleware only checks for a refresh cookie".
- Content-Security-Policy: `middleware.ts` puts a per-request policy on every page it serves, on the response and on
  the request (Next.js reads the nonce from the request header and stamps it on every script it renders). Console
  pages get `consoleCsp` (`src/lib/csp.ts`: `script-src 'self' 'nonce-…' 'strict-dynamic' 'wasm-unsafe-eval'`, no
  `'unsafe-inline'`/`'unsafe-eval'` outside `next dev`; `style-src` keeps `'unsafe-inline'` for style attributes;
  `img-src` and `connect-src` add `blob:` for previews and the model viewer; `object-src 'none'`, `base-uri 'self'`,
  `frame-ancestors 'none'`), `/lockbox` its stricter `lockboxCsp`. The root layout calls `connection()`, so every page
  renders per request (a prerendered page would carry no nonce and could not run). `next.config.ts` sends
  `frame-ancestors 'none'` only on the paths the middleware's matcher skips; keep the two lists in step. Proof:
  `tests/e2e/csp.spec.ts` (every route, no violation; an added inline script, guessed nonce, event attribute,
  `javascript:` link and string-compiled code are refused) against a production build. Under `next dev` on the dev
  box the middleware did not run at all (no login redirect, no CSP; also on `main`), so prove policy changes on a
  production build.
- The WS URL is `ws(s)://<location.host>/ws` unless `NEXT_PUBLIC_VAULTHALLA_WS_ORIGIN` is set. The app expects a reverse
  proxy that routes `/ws` → 36969 and `/preview|/download|/upload` → 36970 (nginx in prod, `Caddyfile` in dev).
  HTTP uploads: `POST /upload/session[?share=1]` → `PUT /upload/<id>/files/<fileId>` → `POST /upload/<id>/finish`
  (`DELETE` on failure); the client splits large drops into several sessions. **Resumable uploads**
  (`docs/reference/transfer-protocol.md` §3, capability `http.upload.resumable`): `transfers.ts` `import()`s
  `features/files/upload/resumable.ts` per upload (never first-load JS); console sources check `meta.hello`
  capabilities, share sources probe with the create itself (an older daemon's plain-text 404/405 → whole-file flow).
  `POST /upload/sessions` (§3.1 body; `vault_id` omitted on shares, `path` the full target path) → parts `PUT
  /upload/sessions/<id>/files/<fid>?offset=` (`?share=1&offset=` on links) → `POST …/finish` (202 polled with
  Retry-After) → `DELETE` on cancel. The engine (`upload/engine.ts`, pure, injected HTTP; `plan.ts` part planning,
  `retry.ts` policy, `digest.ts`, `protocol.ts` readers, `resumeStore.ts`) sends files one at a time, ≤ min(3,
  `max_in_flight`) parts each, part size `default_bytes` capped by `max_bytes` and 64 MiB, never < `min_bytes` but a
  file's last part, every body asserted < 100 000 000 B (Cloudflare). `Content-Digest: sha-256=:…:` only where
  `crypto.subtle` exists (secure contexts; the default plain-HTTP site sends none). Network errors, stalls (120 s
  without progress/answer), 5xx/503 busy and 429 back off (equal jitter, 1 s doubling to 30 s, Retry-After as floor);
  two lost answers in a row or 409 `part_overlap`/`part_conflict` read `GET /upload/sessions/<id>` and send only the
  gaps; 20 failures in a row end the batch as "choose the same files again to resume". sessionStorage
  `vaulthalla-upload-resume` maps (source key, path, size, lastModified) → (upload_id, file_id, expires_at); choosing
  the same file again continues that session ("Resuming … already on the server" note); logout clears it. Per-file
  failures land in `TransferTask.failures` (first 3 shown in the transfers popover). Downloads are preflighted with a
  `HEAD` of the same `/download` URL (status → failed-task message; a folder's 413 means too many entries) before
  handing the URL to the browser with `anchor.download`. Folder ZIPs report their exact size like files. Browsers
  strip a leading dot from saved names themselves (Chromium `SanitizeGeneratedFileName`, Firefox
  `ValidateFileNameForSaving`); the server and the console keep it, and ZIP members keep it.
- `next.config.ts`: SVGR loader (webpack + `turbopack.rules`), `images.localPatterns /preview**`, redirects,
  `devIndicators: false`. `package.json` `sideEffects: ["**/*.css"]`.

## Icons

Vaulthalla's own line icons (24x24, built from the `vaulthalla/icons` set) are committed under `web/src/icons/vh/` and
exported from `src/components/ui/icons.ts`, the only file that imports SVGs. Many export names differ from the file name
(`HouseIcon` is `home.svg`); newer ones follow it. Nothing is fetched at build time. The README beside the files says how
to refresh them; `tools/contracts/test_web_icons_contract.py` keeps files and exports in step.

## Testing

`tests/e2e/console.spec.ts` is the console dogfood suite (route sweep, redirects, ws budget and poller shutdown,
file lifecycle, multi-item drop, shares incl. upload-only dropbox, logout hygiene); run it against a reverse-proxied
install (`VAULTHALLA_E2E_BASE_URL=https://localhost VAULTHALLA_E2E_NO_WEB_SERVER=1`). `lab-first-run.spec.ts` is the
packaged-install proof; `s3-gateway.spec.ts` drives the gateway page by `data-testid`, records the budget policies it
saves (from the `*.budget.policy.upsert` responses on `/ws`) and in `afterAll` acknowledges their "policy <id> was
saved|disabled" alerts on `/cost` before deleting the vaults it created. `preview.spec.ts` covers the rich previews (plans in the listing,
PDF paging, ranged video/seek, audio, codec fallback, text edit/save and 412 conflict, markdown safety, 3D canvases,
no 3D engine chunk on an image preview, preview-only vs download share links) with fixtures from
`tests/e2e/fixtures/preview/generate.mjs`; a preview-only link is made by rewriting the `share.link.create` frame
(`page.routeWebSocket`), since the share dialog only offers presets. `recovery.spec.ts` scripts the `recovery.*` /
`vault.recovery.*` answers on the console socket (`page.routeWebSocket`; everything else reaches the real daemon) and
proves the console's own rules: history sheet, typed `RESTORE`, disclosure acknowledgements, unknown costs never $0.
`mfa.spec.ts` (#357) runs against a real daemon with Chrome's virtual authenticator (CDP `WebAuthn.addVirtualAuthenticator`, ctap2,
internal, resident key, UV) and TOTP codes from `node:crypto` (`helpers/totp.ts`): first-run passkey enrollment then
password + passkey, a UV-less authenticator refused, authenticator-app enrollment and sign-in, a recovery code once.
It needs `auth.webauthn {rp_id: localhost, origins: [http://localhost:3000]}`, the console on `http://localhost:3000`
with `NEXT_PUBLIC_VAULTHALLA_WS_ORIGIN=ws://localhost:<port>` (same host: the cookie), and `VAULTHALLA_E2E_MFA_VH`
(a `vh` that acts as the super admin; accounts are `--role admin`). `helpers/auth.ts` `signIn` finishes the second
factor for the other specs: an admin's first sign-in enrolls an authenticator app (secret and last step in
`test-results/.auth/totp-<user>.json`), later ones enter a code from a step not yet spent.
`devices.spec.ts` scripts `device.*` the same way (list/rename/revoke, number matching right and wrong code, conflict
never closed, countdown by `server_time`, the open's port in the instructions, super-admin remote switch with a
non-default port, advertised endpoints and the `vaulthalla://pair` link, none from an older server) and patches the `auth.refresh` user to a super admin
where needed (UI gating only). With `VAULTHALLA_E2E_OFFLINE=1` it needs no daemon at all: `globalSetup` skips
provisioning, a dummy `refresh` cookie passes the middleware, `auth.refresh` is answered with a scripted user and every
other command is refused (`pnpm exec playwright test tests/e2e/devices.spec.ts` starts `pnpm dev:e2e`; against a
production build, `next start` and `VAULTHALLA_E2E_NO_WEB_SERVER=1 VAULTHALLA_E2E_BASE_URL=http://127.0.0.1:<port>`).
The scripting lives in `helpers/scriptedWs.ts` (`scriptWs(page, owns, answer, {superAdmin})`; `superAdmin` may also be
a list of admin permission bits; `errorData` adds refusal data such as a step-up's family and methods).
`cloud.spec.ts` scripts `meta.hello`, `cloud.*` and `auth.stepup.*` the same way for the cloud page: managed storage
(plan, usage, new-vault default, offer accept/decline, each vault's switch with the typed name, the ended notice), the
relay switch through a scripted step-up, every relay state's words, viewer and non-viewer gating, no panel without the
capability; each layout is screenshotted at 1280 and 390 px into `test-results/` and fails on sideways scrolling or a
control past its panel's edge. No harness daemon can be linked to a fake cloud yet, so these never ran against a real
linked server.
`sync.spec.ts` scripts `meta.hello`, `sync.*` and the vaults for the Sync page, the sidebar's sign and the Sync & cost
tab's live panels (round by push and by polling, a dropped part, a failure during and after a round, copies with what
vouches for them, the missing list, nothing on an older server); `scriptWs`'s `onSocket` hands a spec the way to push an
event.

## Packaging

`web/bin/install_web.sh` (source installs) and `web/bin/build_package.sh` stage `.next/standalone` + `.next/static` +
`public` into `/usr/share/vaulthalla-web`, which runs as `vaulthalla-web.service` (`node server.js`).
