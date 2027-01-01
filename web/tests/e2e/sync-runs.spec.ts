import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { NOW, OFFLINE, count, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// The recorded sync runs of a vault (/vaults/<id>/sync, ws stats.vault.sync.runs, capability health.drilldown): the strip, the
// details of a run, older runs by page, a link to one run, and a server without them. Every answer is scripted:
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/sync-runs.spec.ts

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const ID = 4
const HOUR = 3600
const SHOTS = process.env.VAULTHALLA_E2E_SHOTS
const remote = (id: number, name: string) => ({ id, name, api_key_id: 3, bucket: `photos-${name}`, storage_tier: null, state: 'active' })
const VAULT = {
  id: ID, name: 'Photos', slug: 'photos', type: 's3', description: '', owner_id: 7, is_active: true, quota: 0, created_at: NOW - 86_400 * 200, mount_point: 'photos', allow_fs_write: true,
  storage_layout: 'opaque_v1', encrypt_upstream: true, sync: { enabled: true, interval: 3600, strategy: 'mirror', conflict_policy: 'keep_local' }, remotes: [remote(1, 'aws'), remote(2, 'b2')], api_key_id: 3, bucket: 'photos-aws',
}

// One run an hour, newest first: 120 of them, with something of every kind among the newest.
const LAST = 920
const run = (id: number, over: object = {}) => {
  const started = NOW - (LAST - id) * HOUR - 600
  return {
    id, run_uuid: `run-${id}`, remote_id: id % 2 ? 1 : 2, status: 'success', trigger: 'schedule', retry_attempt: 0, started_at: started, ended_at: started + 42, heartbeat_at: started + 40, duration_seconds: 42,
    num_ops_total: 12, num_failed_ops: 0, num_conflicts: 0, bytes_up: 1.2e9, bytes_down: 0, error_code: null, error_message: null, stall_reason: null, ...over,
  }
}
const OPEN = { ended_at: null, duration_seconds: null }
const SPECIAL: Record<number, object> = {
  920: { ...OPEN, status: 'running', heartbeat_at: NOW - 5, started_at: NOW - 300 },
  919: { ...OPEN, status: 'running', heartbeat_at: NOW - HOUR, started_at: NOW - 2 * HOUR },
  917: { status: 'cancelled', num_ops_total: 0, bytes_up: 0 },
  914: { status: 'error', trigger: 'retry', retry_attempt: 2, num_failed_ops: 3, num_conflicts: 1, error_code: 'SlowDown', error_message: 'The bucket answered 503 SlowDown' },
  910: { status: 'stalled', num_ops_total: 0, bytes_up: 0, stall_reason: 'The price budget for this month is used up' },
}
const RUNS = Array.from({ length: 120 }, (_, i) => run(LAST - i, SPECIAL[LAST - i]))

const open = async (page: Page, { capable = true, vault = VAULT as object, runs = RUNS, denied = false, stats = {} as object, path = `/vaults/${ID}/sync` } = {}) => {
  const answer = (frame: Frame): Answer | undefined => {
    const p = frame.payload ?? {}
    switch (frame.command) {
      case 'meta.hello':
        return { data: { server: { name: 'vaulthalla', version: '1.46.0' }, protocol: { version: 3, min: 1, max: 3 }, capabilities: capable ? ['health.drilldown'] : [], commands: [], contract: { contract_version: 3, contract_hash: 'x', ws_hash: 'x', models_hash: 'x' } } }
      case 'storage.vault.get':
        return { data: { vault } }
      case 'stats.vault.sync':
        return { data: { stats: { vault_id: ID, overall_status: 'healthy', current_state: 'success', sync_interval_seconds: 3600, last_success_at: NOW - HOUR, error_count_24h: 1, ...stats } } }
      case 'stats.vault.operations':
        return { data: { stats: { vault_id: ID, scope: 'vault', overall_status: 'healthy', pending_operations: 0, in_progress_operations: 0, stalled_operations: 0, failed_operations_24h: 0 } } }
      case 'stats.vault.sync.runs': {
        if (denied) return { error: 'Not yours', code: 'denied' }
        const older = runs.filter(r => r.id < Number(p.before_id ?? Infinity))
        const limit = Number(p.limit ?? 100)
        return { data: { stats: { vault_id: ID, runs: older.slice(0, limit), limit, next_before: older.length > limit ? older[limit - 1].id : null } } }
      }
    }
    return undefined
  }
  const sent = await scriptWs(page, c => /^(meta\.hello$|storage\.|stats\.|sync\.|vault\.|pricing\.|recovery\.)/.test(c), answer)
  await page.goto(path)
  await expect(page.getByRole('heading', { name: 'Sync status' })).toBeVisible()
  return sent
}

const shoot = async (page: Page, name: string) => {
  for (const [label, width, height] of [['1280', 1280, 900], ['390', 390, 844]] as const) {
    await page.setViewportSize({ width, height })
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0)
    if (!SHOTS) continue
    await page.waitForTimeout(500)
    await page.screenshot({ path: `${SHOTS}/${name}-${label}.png`, animations: 'disabled' })
  }
  await page.setViewportSize({ width: 1280, height: 900 })
}

const mark = (page: Page, id: number) => page.locator(`[data-testid="sync-run"][data-run="${id}"]`)
const details = (page: Page) => page.getByTestId('sync-run-details')
const reading = (page: Page) => page.getByTestId('sync-run-reading')
const shape = (page: Page, id: number) => mark(page, id).evaluate(el => `${el.querySelector('span')!.className} ${el.querySelector('svg')!.innerHTML}`)

test('a mark for every run, each state with its own shape and icon', async ({ page }) => {
  await open(page)
  await expect(page.getByTestId('sync-run')).toHaveCount(50)
  await expect(mark(page, 920)).toHaveAttribute('data-state', 'running')
  // It says it runs, but it has been silent for an hour.
  await expect(mark(page, 919)).toHaveAttribute('data-state', 'silent')
  await expect(mark(page, 919)).toHaveAccessibleName(/^No sign of life, .*no sign of life since/)
  await expect(mark(page, 914)).toHaveAccessibleName(/^Failed, .*42 s, 12 operations, 1\.2 GB sent, 3 failed, 1 conflict, The bucket answered 503 SlowDown$/)
  const all = await Promise.all([920, 919, 918, 917, 914, 910].map(id => shape(page, id)))
  expect(new Set(all).size).toBe(6)
  await expect(page.getByTestId('sync-runs-legend').getByRole('listitem')).toHaveText(['Success 45', 'Failed 1', 'Stalled 1', 'Cancelled 1', 'No sign of life 1', 'Running 1'])
  await expect(page.getByTestId('sync-runs')).toContainText('up to 30 days. A busy server keeps fewer of those that succeeded')
  // The newest is in view, the page is no wider for it.
  await expect(mark(page, 920)).toBeInViewport()
  await mark(page, 914).hover()
  await shoot(page, '50-sync-runs')
})

test('pointing at a run or reaching it by the arrow keys says what it was', async ({ page }) => {
  await open(page)
  await expect(reading(page)).toContainText('Running')
  await mark(page, 910).hover()
  await expect(reading(page)).toContainText('Stalled')
  await expect(reading(page)).toContainText('The price budget for this month is used up')
  await mark(page, 920).focus()
  await page.keyboard.press('ArrowLeft')
  await expect(mark(page, 919)).toBeFocused()
  await expect(reading(page)).toContainText('no sign of life since')
  await page.keyboard.press('Home')
  await expect(mark(page, 871)).toBeFocused()
  await expect(mark(page, 871)).toBeInViewport()
  // One stop for the Tab key.
  await expect(page.locator('[data-testid="sync-run"][tabindex="0"]')).toHaveCount(1)
})

test('selecting a run opens its details; Back and Escape close them', async ({ page }) => {
  await open(page)
  await mark(page, 914).click()
  await expect(details(page)).toContainText('The bucket answered 503 SlowDown')
  await expect(details(page)).toContainText('as retry 2')
  await expect(details(page)).toContainText('photos-b2')
  await expect(details(page)).toContainText('12, 3 failed')
  await expect(details(page)).toContainText('1.2 GB')
  await expect(details(page).getByRole('link', { name: 'Open sync conflicts' })).toBeVisible()
  expect(new URL(page.url()).search).toBe('?run=914')
  await shoot(page, '51-sync-run')
  await page.goBack()
  await expect(details(page)).toHaveCount(0)
  await mark(page, 919).focus()
  await page.keyboard.press('Enter')
  await expect(details(page)).toContainText('This run never said that it ended')
  await page.keyboard.press('Escape')
  await expect(details(page)).toHaveCount(0)
  await expect(mark(page, 919)).toBeFocused()
  expect(new URL(page.url()).search).toBe('')
})

test('older runs come by page and leave the strip where it was, until all are there', async ({ page }) => {
  const sent = await open(page)
  const older = page.getByRole('button', { name: 'Show older runs' })
  await older.click()
  await expect(page.getByTestId('sync-run')).toHaveCount(100)
  await expect(mark(page, 920)).toBeInViewport()
  expect(sent.filter(f => f.command === 'stats.vault.sync.runs').at(-1)!.payload).toMatchObject({ before_id: 871 })
  await older.click()
  await expect(page.getByTestId('sync-run')).toHaveCount(120)
  await expect(older).toHaveCount(0)
  await expect(page.getByTestId('sync-runs')).toContainText('These are all on record, since')
})

test('a link leads to a run the strip doesn’t show yet, and says when one is gone', async ({ page }) => {
  await open(page, { path: `/vaults/${ID}/sync?run=805` })
  await expect(details(page)).toContainText('run-805')
  await page.keyboard.press('Escape')
  await expect(details(page)).toHaveCount(0)
  expect(new URL(page.url()).search).toBe('')
  await page.goto(`/vaults/${ID}/sync?run=12`)
  await expect(details(page)).toContainText('no longer on record')
})

test('the status says why, and a run that a limit stopped says which limit', async ({ page }) => {
  const reason = 'S3 request budget exceeded for PUT'
  const stopped = run(LAST, { status: 'stalled', stall_reason: reason, num_ops_total: 0, bytes_up: 0 })
  await open(page, { runs: [stopped], stats: { overall_status: 'stalled', stalled_run_count: 1, last_stall_reason: reason } })
  await expect(page.getByTestId('sync-status-reasons')).toHaveText(/limit of PUT requests in one run.*Request guardrails/)
  await expect(page.getByTestId('sync-runs')).not.toContainText('no operations')
  await mark(page, LAST).click()
  await expect(details(page)).toContainText('limit of PUT requests')
  await expect(details(page)).toContainText('not counted')
})

test('the vault’s overview says what is wrong now, not what is over', async ({ page }) => {
  const reason = "bucket_stopped: reels isn't the bucket this vault knew"
  const health = (state: string) => ({ overall_status: state, stalled_run_count: state === 'stalled' ? 1 : 0, last_stall_reason: reason, last_error_message: 'It broke last week', error_count_24h: 2 })
  const sync = page.locator('.panel', { has: page.getByRole('heading', { name: 'Sync health' }) })
  await open(page, { stats: health('stalled') })
  await page.goto(`/vaults/${ID}`)
  await expect(sync).toContainText("reels isn't the bucket this vault knew")
  await expect(sync).not.toContainText('bucket_stopped')
  await open(page, { stats: health('warning') })
  await page.goto(`/vaults/${ID}`)
  await expect(sync).toContainText('2 runs failed in 24 hours, the last one succeeded.')
  await expect(sync).not.toContainText(/the bucket this vault knew|It broke last week/)
  // Runs that failed are one thing, files that failed in a run another: "Failed 24h 0" stood beside "Errors 24h 3".
  await expect(sync.locator('dl').first().locator('dt')).toHaveText(['State', 'Last success', 'Interval', 'Failed runs', 'Failed files', 'Conflicts'])
  const queue = page.locator('.panel', { has: page.getByRole('heading', { name: 'Operation queue' }) })
  await expect(queue.locator('dt').nth(3)).toHaveText('Failed operations')
  for (const label of await page.locator('.panel dt', { hasText: /^Failed / }).all())
    expect(await label.evaluate(el => el.scrollWidth - el.clientWidth), (await label.textContent()) ?? '').toBeLessThanOrEqual(0)
})

test('a local vault has runs, too; one without any says so', async ({ page }) => {
  await open(page, { vault: { ...VAULT, type: 'local', remotes: [], bucket: undefined }, runs: [] })
  await expect(page.getByText('Local vaults don’t sync to a bucket')).toBeVisible()
  await expect(page.getByTestId('sync-runs')).toContainText('No run is on record.')
})

test('an older server is asked nothing and shows nothing; neither does a role that may not see them', async ({ page }) => {
  const sent = await open(page, { capable: false, path: `/vaults/${ID}/sync?run=914` })
  await expect(page.getByRole('heading', { name: 'Sync policy' })).toBeVisible()
  await expect(page.getByTestId('sync-runs')).toHaveCount(0)
  await expect(details(page)).toHaveCount(0)
  expect(count(sent, 'stats.vault.sync.runs')).toBe(0)
  await open(page, { denied: true })
  await expect(page.getByRole('heading', { name: 'Runs' })).toHaveCount(0)
})

test('reduced motion: the running mark stands still', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await open(page)
  expect(await mark(page, 920).locator('span').evaluate(el => getComputedStyle(el).animationName)).toBe('none')
})
