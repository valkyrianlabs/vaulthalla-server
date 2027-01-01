import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { NOW, OFFLINE, count, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// A vault's sync, live, and how complete its copies are (/vaults/<id>/sync; design/sync/progress.md): the running round
// by push and by asking when the server doesn't push, a dropped part, a failure while the round still runs and after it,
// what the provider confirms against what only this server's records say, the list of missing files, and an older server.
// Then the same over all vaults (/sync), and the sign on the sidebar's Sync entry.
// sync.* and the vault are scripted on the console socket (helpers/scriptedWs.ts); every name is made up. The real thing
// is `vhh drill sync`. Screenshots land in test-results/.
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/sync.spec.ts                  # no daemon

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const ID = 3
const MB = 1e6
const GB = 1e9
const tally = (files: number, bytes: number) => ({ files, bytes })
const NONE = tally(0, 0)

const file = (id: number, name: string, bytes: number, over: object = {}) => ({
  file_id: id,
  path: `/2026/${name}`,
  bytes,
  direction: 'up',
  state: 'active',
  bytes_done: 0,
  bytes_fetched: null,
  bytes_per_second: null,
  started_at: NOW - 900,
  ended_at: null,
  parts_retried: 0,
  error: null,
  retry: null,
  ...over,
})

const FAILED = file(21, 'Harbour, take 2.mov', 9.4 * GB, {
  state: 'failed',
  bytes_done: 3.1 * GB,
  ended_at: NOW - 240,
  parts_retried: 6,
  error: 'The connection dropped 7 times at part 12 of 38',
})

const ROUND = {
  run: 'round-1',
  trigger: 'schedule',
  scoped: false,
  phase: 'transferring',
  status: 'running',
  reason: null,
  started_at: NOW - 4 * 3600,
  ended_at: null,
  total: tally(128, 412 * GB),
  done: tally(96, 236 * GB),
  failed: NONE,
  waiting: tally(28, 71 * GB),
  bytes_moved: 268 * GB,
  removals: 0,
  removals_done: 0,
  bytes_per_second: 52 * MB,
  time_left: {
    low_seconds: 5400,
    high_seconds: 7800,
    alone: { files: 1, bytes: 29 * GB, seconds: 3400, bytes_per_second: 9 * MB },
  },
  active: [
    file(11, 'Summer reel, master.mov', 47 * GB, { bytes_done: 14.2 * GB, bytes_per_second: 9.1 * MB }),
    file(12, 'Lighthouse timelapse.mov', 18 * GB, { bytes_done: 11.6 * GB, bytes_per_second: 14.8 * MB }),
    file(13, 'Interview, camera B.mov', 12 * GB, {
      bytes_done: 4.1 * GB,
      state: 'retrying',
      parts_retried: 1,
      retry: { part: 17, parts: 48, attempt: 2, attempts: 6, next_try_at: NOW + 60, cause: 'connection' },
    }),
    file(14, 'Drone, north cliffs.mov', 6.2 * GB, { bytes_done: 2 * GB, bytes_per_second: 15.4 * MB }),
  ],
  active_hidden: 0,
  failures: [] as object[],
  next: [],
}

const AWS = { remote_id: 1, name: 'aws', provider: 'AWS', storage_tier: 'deep_archive', bucket: 'reels-archive', state: 'active', access: 'full' }
const B2 = { ...AWS, remote_id: 2, name: 'b2', provider: 'Backblaze B2', storage_tier: null, bucket: 'reels-second' }
const AFTER = { state: 'after_running', due_at: null, after_seconds: 300 }
const DUE = { state: 'scheduled', due_at: NOW + 3000, after_seconds: null }

const progressOf = (first: object, second: object = { running: null, last: null, next: DUE }) => ({
  vault_id: ID,
  vault_name: 'reels',
  whole_vault: true,
  names_hidden: false,
  remotes: [
    { ...AWS, last: null, ...first },
    { ...B2, ...second },
  ],
})

const PARITY = {
  vault_id: ID,
  vault_name: 'reels',
  whole_vault: true,
  names_hidden: false,
  remotes: [
    {
      ...AWS,
      all: tally(840, 2100 * GB),
      held: tally(808, 1924 * GB),
      proof: { listed: tally(712, 1688 * GB), checksum: tally(58, 160 * GB), records: tally(38, 76 * GB) },
      missing: [
        { reason: 'failed', files: 1, bytes: 9.4 * GB },
        { reason: 'sending', files: 4, bytes: 83 * GB },
        { reason: 'waiting', files: 27, bytes: 83.6 * GB },
      ],
      listed_at: NOW - 86_400 * 2,
      last_success_at: NOW - 86_400,
      surveyed_at: NOW,
    },
    {
      ...B2,
      all: tally(840, 2100 * GB),
      held: tally(840, 2100 * GB),
      proof: { listed: tally(840, 2100 * GB), checksum: NONE, records: NONE },
      missing: [],
      listed_at: NOW - 5400,
      last_success_at: NOW - 600,
      surveyed_at: NOW,
    },
  ],
}

// A second vault, one bucket, all there.
const R2 = { ...AWS, remote_id: 5, name: 'r2', provider: 'Cloudflare R2', storage_tier: null, bucket: 'studio-documents' }
const DOCUMENTS = { vault_id: 4, vault_name: 'documents', whole_vault: true, names_hidden: false, remotes: [{ ...R2, running: null, last: null, next: DUE }] }
const DOCUMENTS_PARITY = {
  ...DOCUMENTS,
  remotes: [{ ...PARITY.remotes[1], ...R2, all: tally(1204, 8.4 * GB), held: tally(1204, 8.4 * GB), proof: { listed: tally(1204, 8.4 * GB), checksum: NONE, records: NONE } }],
}

const MISSING = [
  { file_id: 21, path: '/2026/Harbour, take 2.mov', bytes: 9.4 * GB, reason: 'failed', error: FAILED.error },
  { file_id: 11, path: '/2026/Summer reel, master.mov', bytes: 47 * GB, reason: 'sending', error: null },
  { file_id: 31, path: '/2026/Closing credits.mov', bytes: 2.2 * GB, reason: 'waiting', error: null },
]

const VAULT = {
  id: ID,
  name: 'reels',
  slug: 'reels',
  type: 's3',
  description: '',
  owner_id: 7,
  is_active: true,
  quota: 0,
  created_at: NOW - 86_400 * 200,
  mount_point: 'reels',
  allow_fs_write: true,
  storage_layout: 'opaque_v1',
  encrypt_upstream: true,
  sync: { enabled: true, interval: 3600, strategy: 'mirror', conflict_policy: 'keep_local' },
  remotes: [AWS, B2].map(r => ({ id: r.remote_id, name: r.name, api_key_id: 3, bucket: r.bucket, storage_tier: r.storage_tier, state: 'active' })),
  api_key_id: 3,
  bucket: AWS.bucket,
}

const owns = (command: string) => /^(meta\.hello$|vault\.|storage\.|sync\.|stats\.|pricing\.|recovery\.)/.test(command)

interface World {
  progress: object
  others?: object[]
  capabilities?: string[]
  pushes?: boolean
  // stats.vault.sync, where a test needs it.
  status?: object
  // The server is unreachable while this is true.
  down?: boolean
}

const script = async (page: Page, world: World) => {
  const pushes: ((command: string, data: unknown) => void)[] = []
  const answers = (frame: Frame): Answer | undefined => {
    const progress = { now: Math.floor(Date.now() / 1000), vaults: [world.progress, ...(world.others ?? [])] }
    switch (frame.command) {
      case 'meta.hello':
        return {
          data: {
            server: { name: 'vaulthalla', version: '1.44.0' },
            protocol: { version: 3, min: 1, max: 3 },
            capabilities: world.capabilities ?? ['sync.progress'],
            commands: [],
            contract: { contract_version: 3, contract_hash: 'x', ws_hash: 'x', models_hash: 'x' },
          },
        }
      case 'storage.vault.get':
        return { data: { vault: VAULT } }
      case 'storage.vault.list':
        return { data: { vaults: [VAULT] } }
      case 'sync.progress.subscribe':
        return world.pushes === false ? { error: 'not now', code: 'unavailable' } : { data: progress }
      case 'sync.progress.get':
        return { data: progress }
      case 'sync.progress.unsubscribe':
        return { data: {} }
      case 'sync.parity.get':
        return { data: frame.payload?.vault_id === 4 ? DOCUMENTS_PARITY : PARITY }
      case 'stats.vault.sync':
        return world.status && { data: { stats: world.status } }
      case 'sync.parity.missing':
        return { data: { vault_id: ID, remote_id: 1, total: MISSING.length, offset: 0, files: MISSING } }
    }
    return undefined
  }
  let close = () => {}
  const sent = await scriptWs(page, owns, answers, { onSocket: (push, end) => { pushes.push(push); close = end }, down: () => world.down === true })
  const stop = () => {
    world.down = true
    close()
  }
  const push = (vault: object) => {
    world.progress = vault
    pushes.at(-1)?.('sync.progress.changed', { now: Math.floor(Date.now() / 1000), vault })
  }
  return { sent, push, stop }
}

// The two panels at desktop and phone width: no sideways scrolling, nothing past the edge.
const shoot = async (page: Page, name: string) => {
  const panels = [page.getByTestId('sync-progress'), page.getByTestId('sync-copies').locator('xpath=ancestor::section[1]')]
  for (const [label, size] of [
    ['desktop', { width: 1440, height: 1400 }],
    ['phone', { width: 390, height: 2400 }],
  ] as const) {
    await page.setViewportSize(size)
    await page.evaluate(() => window.scrollTo(0, 0))
    await page.waitForTimeout(250)
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `${label}: no sideways scrolling`).toBe(true)
    const boxes = (await Promise.all(panels.map(async p => ((await p.count()) ? p.boundingBox() : null)))).filter(b => b !== null)
    const top = Math.min(...boxes.map(b => b.y)) - 12
    const bottom = Math.max(...boxes.map(b => b.y + b.height)) + 12
    await page.screenshot({
      path: test.info().outputPath(`${name}-${label}.png`),
      clip: { x: boxes[0].x - 12, y: top, width: boxes[0].width + 24, height: bottom - top },
    })
  }
  await page.setViewportSize({ width: 1280, height: 1000 })
}

test('a round is followed by push, and nothing asks again', async ({ page }) => {
  const { sent, push } = await script(page, { progress: progressOf({ running: ROUND, next: AFTER }) })
  await page.goto(`/vaults/${ID}/sync`)
  const round = page.getByTestId('sync-progress')
  await expect(round).toContainText('65%')
  await expect(round).toContainText('268 GB of 412 GB')
  await expect(round).toContainText('96 of 128 files')
  await expect(round).toContainText('Summer reel, master.mov')
  await expect(round).toContainText('part 17 of 48')
  await shoot(page, 'round')

  push(progressOf({ running: { ...ROUND, bytes_moved: 330 * GB, done: tally(110, 300 * GB) }, next: AFTER }))
  await expect(round).toContainText('80%')

  // A file fails: it says so while the round goes on.
  push(progressOf({ running: { ...ROUND, failed: tally(1, 9.4 * GB), failures: [FAILED] }, next: AFTER }))
  await expect(round).toContainText('Harbour, take 2.mov')
  await expect(round).toContainText('The connection dropped 7 times at part 12 of 38')
  await expect(round).toContainText('1 failed so far')

  // The round is over: what it left behind stays, with when it is tried again.
  push(progressOf({ running: null, last: { ...ROUND, status: 'error', phase: null, ended_at: NOW, active: [], failed: tally(1, 9.4 * GB), failures: [FAILED] }, next: DUE }))
  await expect(round).toContainText('Last round')
  await expect(round).toContainText('Tried again in the next round.')

  // The next one got it through: nothing is left to say.
  push(progressOf({ running: null, last: null, next: DUE }))
  await expect(round).toHaveCount(0)
  expect(count(sent, 'sync.progress.subscribe')).toBeGreaterThan(0)
  expect(count(sent, 'sync.progress.get'), 'asked although the server pushes').toBe(0)
})

test('the copies say who vouches for them, and what is missing by name', async ({ page }) => {
  await script(page, { progress: progressOf({ running: null, next: DUE }) })
  await page.goto(`/vaults/${ID}/sync`)
  const copies = page.getByTestId('sync-copies')
  await expect(copies).toContainText('808 of 840 files')
  await expect(copies).toContainText('All 840 files')
  await expect(copies).toContainText('38')
  await expect(copies.getByRole('listitem').filter({ hasText: 'reels-archive' }).first()).toContainText(/records/i)
  await copies.getByRole('button', { name: 'Show which' }).click()
  const list = page.getByTestId('missing-files')
  await expect(list).toContainText('/2026/Closing credits.mov')
  await expect(list).toContainText('The connection dropped 7 times')
  await shoot(page, 'copies')
})

test('a round that failed as a whole is told beside its copy', async ({ page }) => {
  const reason = '[FSTask:initBins] S3 GET failed (HTTP 403): <Error><Message>Access Denied</Message></Error>'
  await script(page, { progress: progressOf({ running: null, last: { ...ROUND, status: 'error', phase: null, reason, ended_at: NOW, active: [], failed: NONE, failures: [] }, next: DUE }) })
  await page.goto('/sync')
  await expect(page.getByText('The last round of one vault failed.')).toBeVisible()
  await expect(page.getByTestId('sync-copies')).toContainText('The last round failed: S3 GET failed (HTTP 403): Access Denied')
})

test('a round that got everything through says so for a moment, then its card closes', async ({ page }) => {
  const world: World = { progress: progressOf({ running: ROUND, next: AFTER }) }
  const { push } = await script(page, world)
  await page.goto(`/vaults/${ID}/sync`)
  await expect(page.getByTestId('sync-progress')).toContainText('65%')
  push(progressOf({ running: null, last: { ...ROUND, phase: null, status: 'success', done: ROUND.total, active: [], ended_at: NOW }, next: DUE }))
  await expect(page.getByTestId('sync-progress').getByRole('status')).toHaveText('Success')
  await expect(page.getByTestId('sync-progress')).toHaveCount(0)
})

test('a round the server’s restart cut short says how far it came, once, when the server is back', async ({ page }) => {
  const world: World = { progress: progressOf({ running: ROUND, next: AFTER }) }
  const { stop } = await script(page, world)
  await page.goto(`/vaults/${ID}/sync`)
  const round = page.getByTestId('sync-progress')
  await expect(round).toContainText('65%')
  stop()
  // As the server puts it back from the run's record: no files by name.
  world.progress = progressOf({
    running: null,
    last: { ...ROUND, phase: null, status: 'cancelled', reason: 'The server was stopped.', active: [], failed: NONE, failures: [], ended_at: NOW },
    next: DUE,
  })
  world.down = false
  await expect(round).toContainText('Cancelled', { timeout: 20_000 })
  await expect(round).toContainText('96 of 128 files')
  await expect(round).toHaveCount(0)
  await page.reload()
  await expect(page.getByTestId('sync-copies')).toContainText('808 of 840 files')
  await expect(round).toHaveCount(0)
})

test('a round that was cancelled says so, and its card closes as smoothly as it came', async ({ page }) => {
  const { push } = await script(page, { progress: progressOf({ running: ROUND, next: AFTER }) })
  await page.setViewportSize({ width: 1440, height: 1000 })
  await page.goto(`/vaults/${ID}/sync`)
  const round = page.getByTestId('sync-progress')
  const copies = page.getByTestId('sync-copies')
  await expect(round).toContainText('65%')
  await expect(copies).toContainText('808 of 840 files')
  await page.waitForTimeout(500)
  const open = (await copies.boundingBox())!.y
  await page.evaluate(() => {
    const el = document.querySelector('[data-testid="sync-copies"]')!
    const seen: number[] = []
    Object.assign(window, { __steps: seen })
    const look = () => {
      const y = Math.round(el.getBoundingClientRect().y)
      if (seen.at(-1) !== y) seen.push(y)
      requestAnimationFrame(look)
    }
    requestAnimationFrame(look)
  })
  push(progressOf({ running: null, last: { ...ROUND, phase: null, status: 'cancelled', active: [], ended_at: NOW }, next: DUE }))
  await expect(round).toContainText('Cancelled')
  await expect(round).toContainText('96 of 128 files')
  if (process.env.VAULTHALLA_E2E_SHOTS) await page.screenshot({ path: `${process.env.VAULTHALLA_E2E_SHOTS}/sync-cancelled.png` })
  await expect(round).toHaveCount(0)
  const steps = await page.evaluate(() => (window as unknown as { __steps: number[] }).__steps)
  const closed = steps.at(-1)!
  expect(closed).toBeLessThan(open - 200)
  // No step takes more than a part of the way, and none goes back.
  expect(Math.max(...steps.slice(1).map((y, i) => steps[i] - y))).toBeLessThan((open - closed) * 0.7)
  expect(steps.filter(y => y < open - 5 && y > closed + 5).length, 'places between').toBeGreaterThan(4)
})

test('a card whose server has nothing more to say of it closes, too', async ({ page }) => {
  const { push } = await script(page, { progress: progressOf({ running: ROUND, next: AFTER }) })
  await page.goto(`/vaults/${ID}/sync`)
  const round = page.getByTestId('sync-progress')
  await expect(round).toContainText('65%')
  await page.evaluate(() => {
    const card = document.querySelector<HTMLElement>('[data-testid="sync-progress"]')!
    const seen = new Set<number>()
    Object.assign(window, { __heights: seen })
    const look = () => {
      seen.add(Math.round(card.getBoundingClientRect().height))
      requestAnimationFrame(look)
    }
    look()
  })
  push(progressOf({ running: null, last: null, next: DUE }))
  await expect(round).toHaveCount(0)
  expect(await page.evaluate(() => (window as unknown as { __heights: Set<number> }).__heights.size)).toBeGreaterThan(4)
})

test('a server that goes away: the vault’s status says since when nothing is known', async ({ page }) => {
  const { stop } = await script(page, { progress: progressOf({ running: ROUND, next: AFTER }), status: { overall_status: 'syncing', current_state: 'syncing', sync_interval_seconds: 3600, last_success_at: NOW - 86_400, error_count_24h: 0 } })
  await page.goto(`/vaults/${ID}/sync`)
  const status = page.locator('section').filter({ has: page.getByRole('heading', { name: 'Sync status' }) })
  await expect(status).toContainText('Syncing')
  await expect(page.getByTestId('sync-progress')).toContainText('65%')
  const height = (await status.boundingBox())!.height
  stop()
  await expect(page.getByTestId('sync-progress')).toContainText('Can’t reach the server')
  if (process.env.VAULTHALLA_E2E_SHOTS) await page.screenshot({ path: `${process.env.VAULTHALLA_E2E_SHOTS}/sync-status-away.png` })
  await expect(status).toContainText(/Unknown since \d/)
  await expect(status).not.toContainText('Syncing')
  // What doesn't change by itself stays readable, and the panel keeps its size.
  await expect(status).toContainText('1 h')
  expect((await status.boundingBox())!.height).toBeCloseTo(height, 0)
})

test('the copies are read again when a round ends, and its card leaves no gap', async ({ page }) => {
  const { sent, push } = await script(page, { progress: progressOf({ running: null, next: DUE }) })
  await page.setViewportSize({ width: 1440, height: 1000 })
  await page.goto(`/vaults/${ID}/sync`)
  await expect(page.getByTestId('sync-copies')).toContainText('808 of 840 files')
  const copies = page.getByTestId('sync-copies')
  await expect(copies).toBeVisible()
  const before = (await copies.boundingBox())!.y
  const first = count(sent, 'sync.parity.get')
  // The card that comes makes its room, it doesn't push the page down at once: the copies are seen on their way.
  await page.evaluate(() => {
    const el = document.querySelector('[data-testid="sync-copies"]')!
    const seen = new Set<number>()
    Object.assign(window, { __seen: seen })
    const look = () => {
      seen.add(Math.round(el.getBoundingClientRect().y))
      requestAnimationFrame(look)
    }
    requestAnimationFrame(look)
  })
  push(progressOf({ running: ROUND, next: AFTER }))
  await expect(page.getByTestId('sync-progress')).toContainText('65%')
  await expect.poll(async () => (await copies.boundingBox())!.y).toBeGreaterThan(before + 200)
  await page.waitForTimeout(500)
  const there = (await copies.boundingBox())!.y
  const between = (await page.evaluate(() => [...(window as unknown as { __seen: Set<number> }).__seen])).filter(y => y > before + 5 && y < there - 5)
  expect(between.length, 'places between').toBeGreaterThan(2)
  const began = count(sent, 'sync.parity.get')
  expect(began, 'asked again as the round began').toBe(first + 1)
  push(progressOf({ running: null, last: { ...ROUND, phase: null, status: 'success', done: ROUND.total, active: [], ended_at: NOW }, next: DUE }))
  await expect.poll(() => count(sent, 'sync.parity.get')).toBe(began + 1)
  await expect(page.getByTestId('sync-progress')).toHaveCount(0, { timeout: 15_000 })
  expect((await copies.boundingBox())!.y).toBeCloseTo(before, 0)
})

test('a server that goes away: a round no longer claims to run', async ({ page }) => {
  const { stop } = await script(page, { progress: progressOf({ running: ROUND, next: AFTER }) })
  await page.goto('/sync')
  const round = page.getByTestId('sync-progress')
  await expect(round).toContainText('52 MB/s now')
  stop()
  await expect(round).toContainText('Can’t reach the server')
  await expect(round).toContainText('65%')
  await expect(round).not.toContainText('/s now')
  await expect(page.getByText('Can’t reach the server. This is what it said last.')).toBeVisible()
  await expect(page.getByTestId('sync-copies')).toContainText('808 of 840 files')
})

test('without push the page asks every few seconds', async ({ page }) => {
  const world: World = { progress: progressOf({ running: ROUND, next: AFTER }), pushes: false }
  const { sent } = await script(page, world)
  await page.goto(`/vaults/${ID}/sync`)
  await expect(page.getByTestId('sync-progress')).toContainText('65%')
  world.progress = progressOf({ running: { ...ROUND, bytes_moved: 330 * GB }, next: AFTER })
  await expect(page.getByTestId('sync-progress')).toContainText('80%', { timeout: 12_000 })
  expect(count(sent, 'sync.progress.get')).toBeGreaterThan(1)
})

test('an older server is asked nothing and shows nothing', async ({ page }) => {
  const { sent } = await script(page, { progress: progressOf({ running: ROUND, next: AFTER }), capabilities: [] })
  await page.goto(`/vaults/${ID}/sync`)
  await expect(page.getByRole('heading', { name: 'Sync status' })).toBeVisible()
  await expect(page.getByTestId('sync-progress')).toHaveCount(0)
  await expect(page.getByTestId('sync-copies')).toHaveCount(0)
  expect(sent.filter(f => f.command.startsWith('sync.progress') || f.command.startsWith('sync.parity'))).toEqual([])
})

test('the Sync page shows every vault, and the sidebar carries a sign while one moves', async ({ page }) => {
  const { sent, push } = await script(page, { progress: progressOf({ running: ROUND, next: AFTER }), others: [DOCUMENTS] })
  await page.setViewportSize({ width: 1440, height: 1400 })
  await page.goto('/sync')
  const entry = page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: /^Sync(?! Conflicts)/ })
  await expect(entry).toHaveAccessibleName(/syncing, 65%/)
  await expect(entry.getByTestId('nav-sign')).toBeVisible()
  await expect(page.getByText('One vault is syncing.')).toBeVisible()
  const rounds = page.getByTestId('sync-progress')
  await expect(rounds).toContainText('reels to AWS')
  const copies = page.getByTestId('sync-copies')
  await expect(copies).toContainText('documents to Cloudflare R2')
  await expect(copies).toContainText('All 1,204 files')
  await expect(copies).toContainText('808 of 840 files')
  await page.screenshot({ path: test.info().outputPath('sync-page.png') })
  await shoot(page, 'overview')

  // One failed: another shape, and the words say so.
  push(progressOf({ running: { ...ROUND, failed: tally(1, 9.4 * GB), failures: [FAILED] }, next: AFTER }))
  await expect(entry).toHaveAccessibleName(/a sync needs a look, 65%/)
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.screenshot({ path: test.info().outputPath('sync-page-failed.png') })
  await page.getByRole('button', { name: 'Collapse sidebar' }).click()
  await expect(entry).toHaveAccessibleName(/a sync needs a look/)
  await page.screenshot({ path: test.info().outputPath('sync-page-collapsed.png'), clip: { x: 0, y: 0, width: 300, height: 500 } })
  await page.getByRole('button', { name: 'Expand sidebar' }).click()

  // The next round only compares: no sign. The other vault may no longer be followed: it goes.
  push(progressOf({ running: { ...ROUND, total: NONE, done: NONE, waiting: NONE, bytes_moved: 0, active: [], phase: 'comparing' }, next: AFTER }))
  await expect(entry.getByTestId('nav-sign')).toHaveCount(0)
  await expect(page.getByText('Nothing is being sent right now.')).toBeVisible()

  // The vault's own tab lives on the same subscription.
  await copies.getByRole('link', { name: 'reels' }).first().click()
  await expect(page).toHaveURL(new RegExp(`/vaults/${ID}/sync$`))
  await expect(page.getByTestId('sync-copies')).toContainText('808 of 840 files')
  expect(count(sent, 'sync.progress.subscribe')).toBe(count(sent, 'sync.progress.unsubscribe') + 1)
  expect(count(sent, 'sync.progress.get')).toBe(0)
})

test('on a phone the sign is in the navigation sheet', async ({ page }) => {
  await script(page, { progress: progressOf({ running: ROUND, next: AFTER }) })
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/sync')
  const sheet = page.getByRole('dialog')
  await page.getByRole('button', { name: 'Open navigation' }).click()
  await expect(sheet.getByRole('link', { name: /^Sync/ })).toHaveAccessibleName(/syncing, 65%/)
  await page.waitForTimeout(300)
  await page.screenshot({ path: test.info().outputPath('sync-sheet.png') })
})

test('an older server has no Sync entry, and the page says why', async ({ page }) => {
  const { sent } = await script(page, { progress: progressOf({ running: ROUND, next: AFTER }), capabilities: [] })
  await page.setViewportSize({ width: 1280, height: 900 })
  await page.goto('/sync')
  await expect(page.getByText('This server does not report its sync yet')).toBeVisible()
  await expect(page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: /^Sync/ })).toHaveCount(0)
  expect(sent.filter(f => f.command.startsWith('sync.progress') || f.command.startsWith('sync.parity'))).toEqual([])
})
