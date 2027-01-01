import { expect, test, type Page } from '@playwright/test'
import { explicitSkipRequested } from './helpers/auth'
import { start, vault } from './helpers/healthServer'
import { NOW, OFFLINE, count } from './helpers/scriptedWs'
import { FAILING, LOCAL, PHOTOS, SLOW, SYNC_FAILING, TROUBLE, WELL, openVault } from './fixtures/vaultServer'

// A vault's page in its quiet form: one line answers, a row for each thing that matters, what Health found stands there, a row opens
// beside the page with every figure, and nothing moves while the answers come in. Only against a scripted server.
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/vault-quiet.spec.ts
//     VAULTHALLA_E2E_SHOTS=<directory> keeps pictures.

test.skip(explicitSkipRequested() || !OFFLINE, 'a scripted server only')
test.use({ viewport: { width: 1280, height: 900 } })

const answer = (page: Page) => page.getByTestId('vault-answer')
const row = (page: Page, id: string) => page.locator(`[data-testid="health-check"][data-check="${id}"]`)
const panel = (page: Page) => page.getByTestId('vault-check-panel')
const standing = (page: Page) => expect(page.getByTestId('vault-overview')).toBeVisible()
const shot = async (page: Page, name: string) => {
  if (!process.env.VAULTHALLA_E2E_SHOTS) return
  await page.waitForTimeout(700)
  await page.screenshot({ path: `${process.env.VAULTHALLA_E2E_SHOTS}/${name}.png`, animations: 'disabled' })
}

test('a vault that is well: one sentence, six rows with one fact each, the trends folded', async ({ page }) => {
  await openVault(page)
  await expect(answer(page).getByRole('heading')).toHaveText('All is well')
  await expect(answer(page)).toContainText('Live')
  await expect(page.getByTestId('health-check')).toHaveCount(6)
  await expect(row(page, 'sync')).toContainText(/Last success .*2\.4 GB in 24 hours/)
  await expect(row(page, 'storage')).toContainText('48,211 files in 1,204 folders')
  await expect(row(page, 'activity')).toContainText('84 uploads, 6 renames')
  await expect(row(page, 'protection')).toContainText(/Encrypted.*Local snapshots/)
  await expect(row(page, 'shares')).toContainText('5 active links, 2 public')
  await expect(row(page, 'cost')).toContainText('$1.84 spent this month')
  // Three have a day to show.
  await expect(page.getByTestId('health-check').locator('svg[role="img"]')).toHaveCount(3)
  await expect(page.getByTestId('vault-trends')).toHaveAttribute('data-open', 'false')
  await expect(page.getByTestId('vault-chart')).toHaveCount(0)
})

test('what Health found stands on the vault’s page with what it says of this one, and opens there', async ({ page }) => {
  const { change } = await openVault(page, { stats: FAILING, findings: [SYNC_FAILING] })
  await expect(answer(page).getByRole('heading')).toHaveText('2 things need attention')
  const found = page.getByTestId('health-finding')
  await expect(found).toHaveCount(1)
  // Not "2 vaults fail to sync".
  await expect(found).toContainText('S3 GET failed (HTTP 403): Access Denied')
  await expect(row(page, 'sync')).toHaveAttribute('data-state', 'critical')
  await expect(row(page, 'activity')).toContainText('2 operations failed in 24 hours.')
  await found.getByRole('button', { name: /This vault keeps failing to sync/ }).click()
  const inspector = page.getByTestId('health-inspector')
  await expect(inspector).toContainText('The credential may not write there any more.')
  await expect(page).toHaveURL(/\/vaults\/4\?finding=system\.storage\.sync_failing$/)
  await page.keyboard.press('Escape')
  await expect(inspector).toHaveCount(0)
  await expect(page).toHaveURL(/\/vaults\/4$/)
  await change({ findings: [] })
  await expect(page.locator('[data-testid="health-finding"][data-state="resolved"]')).toHaveCount(1)
})

test('a row opens beside the page: why, what to try, where, its day, and every figure; Back closes it', async ({ page }) => {
  await openVault(page, { stats: FAILING })
  await row(page, 'sync').getByRole('button').click()
  await expect(panel(page)).toContainText('12 operations failed in 24 hours.')
  await expect(panel(page)).toContainText('The next run tries again by itself.')
  await expect(panel(page).getByRole('link', { name: 'Sync settings' })).toHaveAttribute('href', '/vaults/4/sync')
  await expect(panel(page).getByTestId('vault-check-chart').getByTestId('chart-band')).toBeVisible()
  await expect(panel(page)).toContainText(/Failed runs in 24 hours98 in 7 days96/)
  await expect(page).toHaveURL(/\?check=sync$/)
  await page.goBack()
  await expect(panel(page)).toHaveCount(0)
  await expect(row(page, 'sync').getByRole('button')).toBeFocused()
  // The address opens it as well.
  await page.goto('/vaults/4?check=activity')
  await expect(panel(page)).toContainText('The destination already has a file with this name')
  await expect(panel(page).getByRole('link', { name: 'Open files' })).toHaveAttribute('href', '/files/4')
})

// Everything the eleven panels showed, by the row that has it now.
const FIGURES: Record<string, string[]> = {
  sync: ['Now', 'Last success', 'Interval', 'Failed runs in 24 hours', '2 in 7 days', 'Failed operations in 24 hours', '0 retries', 'Open conflicts', 'Sent in 24 hours', '2.1 GB', 'Received in 24 hours', '300 MB'],
  storage: ['Stored', 'no quota', 'On disk', '110 GB', 'Cache', 'Free', '510 GB', 'Files', 'Folders', 'Average file', 'Largest file', 'Space by file type', '.mov', 'other', 'Latency', 'at most 912 ms', 'Errors', 'of 18,211 requests', 'Last success', 'In the trash', 'kept for 30 days', 'Trash in buckets', 'Empty the trash', 'Past its time', 'Cached files', 'of at most 10 GB', 'Sync history', 'kept 30 days', 'Audit entries', '2,881'],
  activity: ['Uploads', '611 in 7 days', 'Deletes', 'Moves', 'Renames', 'Copies', 'Restores', 'Added', 'Removed', 'IMG_20260714_183211.jpg', 'Most active', '71 changes', 'Waiting', 'In progress', 'Stalled', 'Failed in 24 hours', '1 cancelled', 'Uploads through share links'],
  protection: ['Encrypted', 'Key version', '41 days old', 'Files on the current key', 'Integrity', 'Denied in 24 hours', 'Throttled in 24 hours', 'Earlier versions', 'Local snapshots', 'Scheduled backup', 'Not set up'],
  shares: ['Active', '1 new today', 'Public', 'With a verified e-mail', 'Downloads in 24 hours', 'Uploads in 24 hours', 'Denied in 24 hours', 'Wedding pictures', '212 visits'],
  cost: ['Spent', 'Projected', 'Budgets', 'Warnings', 'Critical alerts', 'Blocked syncs in 24 hours'],
}
const PLACES: Record<string, string> = { sync: '/vaults/4/sync', storage: '/vaults/4/settings', activity: '/files/4', protection: '/vaults/4/settings#recovery', shares: '/vaults/4/shares', cost: '/cost?vault=4' }

test('nothing the panels showed is lost: each figure is in the details of its row', async ({ page }) => {
  await openVault(page)
  await standing(page)
  for (const [id, words] of Object.entries(FIGURES)) {
    await row(page, id).getByRole('button').click()
    await expect(panel(page)).toHaveAttribute('data-check', id)
    for (const word of words) await expect(panel(page), `${id}: ${word}`).toContainText(word)
    await expect(panel(page).locator(`a[href="${PLACES[id]}"]`)).toHaveCount(1)
    await shot(page, `row-${id}`)
    await page.keyboard.press('Escape')
    await expect(panel(page)).toHaveCount(0)
  }
})

test('a backup that fails, and refused requests, are told by their row', async ({ page }) => {
  const stats = { ...WELL,
    'stats.vault.recovery': { ...WELL['stats.vault.recovery'], backup_policy_present: true, backup_enabled: true, backup_status: 'error', recovery_readiness: 'failing', backup_interval_seconds: 86_400, last_backup_at: 1_790_000_000, next_expected_backup_at: 1_790_086_400, missed_backup_count_estimate: 3, last_error: 'disk full' },
    'stats.vault.security': { ...WELL['stats.vault.security'], overall_status: 'warning', unauthorized_access_attempts_24h: 4, last_denied_access_reason: 'wrong password' } }
  await openVault(page, { stats })
  await expect(answer(page)).toContainText(/Protection and recovery need attention.*The last backup failed: disk full/)
  await row(page, 'protection').getByRole('button').click()
  for (const word of ['Share links refused 4 requests in 24 hours.', 'The last refusal: wrong password', 'Last backup', 'Next due', 'Missed']) await expect(panel(page)).toContainText(word)
})

test('the trends: a chart each under one crosshair, with a band and a gap, over a day, a week or a month', async ({ page }) => {
  const { sent } = await openVault(page)
  await standing(page)
  // One day, for the rows. The rest is asked once somebody unfolds them.
  const asked = () => [...new Set(sent.filter(f => f.command === 'stats.vault.trends').map(f => f.payload?.window_hours))]
  expect(asked()).toEqual([24])
  await page.getByTestId('vault-trends').getByRole('button', { name: /Trends/ }).click()
  const charts = page.getByTestId('vault-chart')
  await expect(charts).toHaveCount(6)
  await expect(charts.first().getByTestId('chart-band')).toBeVisible()
  await page.getByRole('radio', { name: '24 h' }).click()
  // The server was off for two hours: two stretches, not one line across.
  await expect.poll(() => charts.first().getByTestId('chart-band').locator('path').count()).toBe(2)
  await shot(page, 'trends')
  await charts.first().locator('svg[role="img"]').hover()
  await expect(page.getByTestId('chart-reading')).toHaveCount(6)
  await page.getByRole('radio', { name: '30 d' }).click()
  await expect(charts.first().locator('svg[role="img"]')).toHaveAttribute('aria-label', 'Stored, last 30 days')
  // It stays as somebody left it.
  await page.reload()
  await expect(charts).toHaveCount(6)
})

test('a vault on this server only has no sync to chart', async ({ page }) => {
  await openVault(page, { path: '/vaults/6#trends' })
  await expect(page.locator('main header')).toContainText(LOCAL.name as string)
  await expect(row(page, 'sync')).toContainText('No bucket. Its files are on this server only')
  await expect(row(page, 'sync')).toHaveAttribute('data-state', 'idle')
  await expect(page.getByTestId('vault-chart')).toHaveCount(4)
})

test('what a role may not read is left out, and nothing at all says so once', async ({ page }) => {
  await openVault(page, { stats: { ...WELL, 'stats.vault.shares': null, 'stats.vault.pricing': null } })
  await standing(page)
  await expect(page.getByTestId('health-check')).toHaveCount(4)
  await expect(answer(page)).toContainText('All is well')
  const none = Object.fromEntries(Object.keys(WELL).map(k => [k, null]))
  const nothing = await page.context().newPage()
  await openVault(nothing, { stats: none, recovery: null })
  await expect(nothing.getByText('Your role can’t read the statistics of this vault.', { exact: false })).toBeVisible()
  await expect(nothing.getByTestId('health-check')).toHaveCount(0)
})

test('while the server is away the readings stay, and nobody claims that all is well', async ({ page }) => {
  const { stop } = await openVault(page)
  await expect(answer(page)).toContainText('All is well')
  stop()
  await expect(answer(page).getByRole('heading')).toHaveText('Can’t reach the server')
  await expect(answer(page)).toContainText(/Last reading \d/)
  await expect(row(page, 'storage')).toHaveAttribute('data-state', 'unknown')
  await expect(row(page, 'storage')).toContainText('48,211 files')
})

// --- it holds still

const watch = (page: Page) =>
  page.addInitScript(() => {
    const seen = { shifted: 0 }
    Object.assign(window, { seen })
    new PerformanceObserver(list => {
      for (const e of list.getEntries() as (PerformanceEntry & { value: number; hadRecentInput: boolean })[]) if (!e.hadRecentInput) seen.shifted += e.value
    }).observe({ type: 'layout-shift', buffered: true })
  })
const shifted = (page: Page) => page.evaluate(() => (window as unknown as { seen: { shifted: number } }).seen.shifted)

for (const [state, over] of [['well', {}], ['failing', { stats: FAILING, findings: [SYNC_FAILING] }]] as [string, NonNullable<Parameters<typeof openVault>[1]>][])
  for (const [tab, path] of [['the overview', '/vaults/4'], ['the Sync tab', '/vaults/4/sync']] as const)
    for (const width of [1440, 768, 390])
      test(`nothing moves on ${tab} at ${width} while the answers come in, one after another (${state})`, async ({ page }) => {
        await page.setViewportSize({ width, height: 900 })
        await watch(page)
        await openVault(page, { ...over, path, delay: SLOW, drilldown: true })
        await expect(path.endsWith('sync') ? page.getByRole('button', { name: 'Save sync settings' }) : page.getByTestId('vault-overview')).toBeVisible()
        await page.waitForTimeout(1_200)
        const moved = await shifted(page)
        test.info().annotations.push({ type: 'layout shift', description: `${state} ${path} ${width}: ${moved.toFixed(4)}` })
        expect(moved).toBeLessThan(0.02)
      })

test('the tabs stay where they are when the storage says how it is, however little room the line has', async ({ page }) => {
  // What just fits beside "Active" wraps beside "Storage healthy".
  await watch(page)
  const refused = { stats: Object.fromEntries(Object.keys(WELL).map(c => [c, null])), recovery: null, role: ['admin.vaults.user.view'], trouble: { ...TROUBLE, reason: undefined } }
  for (const [width, bucket, over] of [[390, 'broken', {}], [390, 'tapes-2026', {}], [768, 'reels', {}], [768, 'family-tapes-2026', {}], [390, 'broken', refused], [768, 'reels', refused]] as const) {
    await page.setViewportSize({ width, height: 900 })
    await openVault(page, { ...over, delay: SLOW, record: { owner_id: 1, remotes: [{ ...PHOTOS.remotes[0], bucket, provider: 'Other', state: width === 390 ? 'paused' : 'active' }] } })
    await standing(page)
    await page.waitForTimeout(400)
    expect(await shifted(page), `${bucket} at ${width}`).toBeLessThan(0.01)
  }
})

test('the places stand where the rows will, before anything is known', async ({ page }) => {
  await openVault(page, { delay: { ...SLOW, 'stats.vault.security': 1_100 } })
  await expect(page.getByTestId('vault-places')).toBeVisible()
  if (process.env.VAULTHALLA_E2E_SHOTS) await page.screenshot({ path: `${process.env.VAULTHALLA_E2E_SHOTS}/loading.png` })
  const before = (await row(page, 'storage').boundingBox())!
  await standing(page)
  expect((await row(page, 'storage').boundingBox())!.y).toBeCloseTo(before.y, 0)
})

test('reduced motion: the panel is just there, and no loop runs', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await openVault(page)
  await row(page, 'storage').getByRole('button').click()
  await expect(panel(page)).toBeVisible()
  const loops = () => page.evaluate(() => document.getAnimations().filter(a => a.effect?.getTiming().iterations === Infinity).length)
  await expect.poll(loops).toBe(0)
  // No copy of the title flies across the page.
  await expect(page.locator('body > h2')).toHaveCount(0)
})

test('a phone: the rows, a panel over the whole page, and nothing wider than the window', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await openVault(page, { stats: FAILING, findings: [SYNC_FAILING] })
  await standing(page)
  const wide = () => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  expect(await wide()).toBeLessThanOrEqual(0)
  await row(page, 'storage').getByRole('button').click()
  await expect(panel(page)).toContainText(PHOTOS.name as string)
  expect((await panel(page).boundingBox())!.width).toBeCloseTo(390, 0)
  await shot(page, 'phone-row')
  expect(await wide()).toBeLessThanOrEqual(0)
})

test('who may not read the statistics is told that the sync fails, without a reason or a way that is closed', async ({ page }) => {
  const refused = Object.fromEntries(Object.keys(WELL).map(c => [c, null]))
  const { sent } = await openVault(page, { stats: refused, recovery: null, role: [], trouble: { ...TROUBLE, reason: undefined } })
  await expect(answer(page).getByRole('heading')).toHaveText('Sync needs attention')
  await expect(row(page, 'sync')).toContainText('Sync failing')
  await expect(row(page, 'sync')).toHaveAttribute('data-state', 'critical')
  await row(page, 'sync').getByRole('button').click()
  await expect(panel(page)).toContainText('Sync failing')
  await expect(panel(page).getByRole('link')).toHaveCount(0)
  expect(count(sent, 'health.findings.list')).toBe(0)
})

// --- search, and what stands around the page

const palette = (page: Page) => page.getByRole('dialog', { name: 'Search and commands' })
const look = async (page: Page, words: string) => {
  await expect(page.getByRole('button', { name: /Search or jump to/ })).toBeVisible()
  await page.keyboard.press('ControlOrMeta+k')
  await expect(palette(page)).toBeVisible()
  await page.keyboard.type(words)
}
const picked = (page: Page) => palette(page).locator('[cmdk-item][data-selected=true]')

test('⌘K finds a finding, a metric, a vault’s trends and the Database page, and opens each', async ({ page }) => {
  await openVault(page, { findings: [SYNC_FAILING] })
  await standing(page)
  await look(page, 'keeps failing')
  await expect(picked(page)).toContainText('A vault keeps failing to sync')
  await shot(page, 'palette-finding')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/health\?finding=system\.storage\.sync_failing$/)
  await expect(page.getByTestId('health-inspector')).toBeVisible()
  await page.keyboard.press('Escape')
  await look(page, 'database size')
  await expect(picked(page)).toContainText('Database size')
  await shot(page, 'palette-metric')
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('trend-explorer').getByRole('heading', { name: 'Database size' })).toBeVisible()
  await page.keyboard.press('Escape')
  await look(page, 'postgres')
  await expect(picked(page)).toContainText('Database')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/health\/database$/)
  await look(page, 'photos trends')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/vaults\/4#trends$/)
  await expect(page.getByTestId('vault-chart')).toHaveCount(6)
})

test('⌘K asks Health nothing for an account that may not see it', async ({ page }) => {
  const { sent } = await start(page, [], { findings: [SYNC_FAILING] }, '/vaults')
  await look(page, 'keeps failing')
  await page.waitForTimeout(300)
  await expect(palette(page)).not.toContainText('A vault keeps failing to sync')
  expect(count(sent, 'health.findings.list') + count(sent, 'stats.system.trends')).toBe(0)
})

test('a finding tells what happened in the hour before it opened, and asks once', async ({ page }) => {
  const opened = NOW - 4 * 3600
  const change = (ago: number, message: string) => ({ kind: 'config_changed', at: opened - ago, message, severity: null, class: null, subject: null, title: null, actor: 'ana' })
  const own = { kind: 'finding_opened', at: opened, message: '', severity: 'error', class: SYNC_FAILING.class, subject: '', title: SYNC_FAILING.class_title }
  const { sent } = await start(page, 'all', { findings: [SYNC_FAILING], changes: [change(600, 'The credential b2 was replaced'), change(5_000, 'Long before')] .concat(own as never) as never }, `/health?finding=${SYNC_FAILING.class}`)
  const around = page.getByTestId('inspector-around')
  await expect(around).toContainText('Around this time')
  await expect(around.getByRole('listitem')).toHaveText([/The credential b2 was replaced, by ana/])
  await around.scrollIntoViewIfNeeded()
  await shot(page, 'around-this-time')
  await page.waitForTimeout(500)
  const asked = sent.filter(f => f.command === 'health.events.list')
  expect(asked).toHaveLength(1)
  expect(asked[0].payload).toMatchObject({ since: opened - 3600, until: opened + 1 })
})

test('the living header stands still in a window that isn’t in use', async ({ page }) => {
  await page.addInitScript(() => {
    const w = window as unknown as { inUse: boolean }
    w.inUse = true
    document.hasFocus = () => w.inUse
  })
  await start(page, 'all', {}, '/health')
  const gpu = await page.evaluate(() => document.createElement('canvas').getContext('webgl', { failIfMajorPerformanceCaveat: true }) !== null)
  test.skip(!gpu, 'no WebGL on a graphics card here')
  const gate = page.locator('[data-living]')
  await expect(gate).toHaveAttribute('data-living', 'running')
  const use = (inUse: boolean) => page.evaluate(now => {
    ;(window as unknown as { inUse: boolean }).inUse = now
    window.dispatchEvent(new Event(now ? 'focus' : 'blur'))
  }, inUse)
  await use(false)
  await expect(gate).toHaveAttribute('data-living', 'still')
  await shot(page, 'living-still')
  await use(true)
  await expect(gate).toHaveAttribute('data-living', 'running')
})

test('the Lockboxes entry stands in the sidebar as the page is drawn, and moves nothing there', async ({ page }) => {
  const { state } = await start(page, 'all', { capabilities: ['lockbox.v1'], delay: { 'meta.hello': 900 }, vaults: [vault(4, 'Photos')] }, '/shares')
  const nav = page.getByRole('navigation', { name: 'Main' })
  const entry = nav.getByRole('link', { name: 'Lockboxes', exact: true })
  const below = nav.getByRole('link', { name: 'Devices' })
  await expect(entry).toBeVisible()
  const top = (await below.boundingBox())!.y
  await page.reload()
  await expect(below).toBeVisible()
  expect((await below.boundingBox())!.y).toBeCloseTo(top, 0)
  await expect(entry).toBeVisible()
  await shot(page, 'lockboxes-entry')
  // The server no longer has them: the entry goes, and isn't there the next time.
  state.capabilities = []
  await page.reload()
  await expect(entry).toHaveCount(0)
  await page.reload()
  await expect(below).toBeVisible()
  await expect(entry).toHaveCount(0)
})
