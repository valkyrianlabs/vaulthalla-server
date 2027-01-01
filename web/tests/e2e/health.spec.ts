import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { ADMIN, FUSE, MANAGE, SHOTS, VIEW, budget, database, failures, fuse, queue, retention, shoot, silenced, start, syncFailing } from './helpers/healthServer'
import { OFFLINE, count } from './helpers/scriptedWs'

// The health overview: its headline, the seven checks, what needs attention (design/health/findings.md §11), the inspector,
// the pinned trends, a server that goes away and a phone. Everything it reads is scripted on the console socket. Offline, with
// no daemon:
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/health.spec.ts
// VAULTHALLA_E2E_SHOTS=<directory> keeps pictures.

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const header = (page: Page) => page.getByTestId('health-header')
const check = (page: Page, id: string) => page.locator(`[data-testid="health-check"][data-check="${id}"]`)
const row = (page: Page, cls: string) => page.locator(`[data-testid="health-finding"][data-class="${cls}"]`)
const silence = (page: Page, cls: string) => page.locator(`[data-testid="health-silence"][data-class="${cls}"]`)
const inspector = (page: Page) => page.getByTestId('health-inspector')
const inspected = (page: Page) => new URL(page.url()).searchParams.get('finding')

// --- the page

test('a quiet server: the answer, seven checks with their facts, and nothing else', async ({ page }) => {
  await start(page, ADMIN)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/All is well/)
  await expect(header(page)).toHaveAttribute('data-state', 'healthy')
  await expect(header(page)).toContainText('Version 1.45.0')
  await expect(page.getByTestId('health-live')).toHaveAttribute('data-live', 'true')
  await expect(page.locator('#health-attention')).toHaveCount(0)
  await expect(page.locator('#health-silenced')).toHaveCount(0)

  await expect(page.getByTestId('health-check')).toHaveCount(7)
  const states = { runtime: 'healthy', filesystem: 'healthy', storage: 'healthy', database: 'healthy', operations: 'healthy', sync: 'healthy', cost: 'idle' }
  for (const [id, state] of Object.entries(states)) await expect(check(page, id)).toHaveAttribute('data-state', state)
  await expect(check(page, 'runtime')).toContainText('37 of 37 services running')
  await expect(check(page, 'storage')).toContainText(/free of/)
  await expect(check(page, 'database')).toContainText('99.1% of reads came from cache')
  await expect(check(page, 'database').getByRole('link')).toHaveAttribute('href', '/health/database')
  await expect(check(page, 'cost')).toContainText('No budget is set')
  // What is known, not that every file is where it belongs.
  await expect(check(page, 'sync')).toContainText('No sync problems')
  await expect(header(page)).toContainText('Up 12 d 4 h')
  await expect(check(page, 'filesystem').getByRole('img', { name: /last 24 hours/ })).toBeVisible()
  await shoot(page, '01-quiet')
})

test('a finding has the width of the card for its words in a window of 1024 pixels', async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 })
  await start(page, MANAGE, { findings: [failures] })
  const title = row(page, 'system.operations.failed_recent').locator('[data-finding-title]')
  await expect(title).toBeVisible()
  expect((await title.boundingBox())!.height, 'the title is one line').toBeLessThan(30)
})

test('the facts of the checks can be read in a window of 1024 pixels', async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 })
  await start(page, ADMIN)
  await expect(check(page, 'database')).toContainText('99.1% of reads came from cache')
  for (const fact of await page.getByTestId('check-fact').all()) expect((await fact.boundingBox())!.width).toBeGreaterThan(200)
})

test('an account that is no super admin has no link to the costs', async ({ page }) => {
  await start(page, VIEW)
  await expect(check(page, 'cost')).toHaveAttribute('data-state', 'idle')
  await expect(check(page, 'cost').getByRole('link')).toHaveCount(0)
})

test('one finding leads the page and its check', async ({ page }) => {
  await start(page, ADMIN, { findings: [fuse] })
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/1 thing needs attention/)
  await expect(header(page)).toHaveAttribute('data-state', 'critical')
  await expect(row(page, FUSE)).toContainText('Open since')
  await expect(check(page, 'filesystem')).toHaveAttribute('data-state', 'critical')
  await expect(check(page, 'filesystem').getByTestId('check-fact')).toHaveText(/4\.8% of filesystem operations failed/)
  await expect(page.getByRole('link', { name: 'System health: 1 error' })).toBeVisible()
  await shoot(page, '02-one-finding')
})

test('a queue in which something stalled isn’t idle', async ({ page }) => {
  await start(page, ADMIN, { findings: [{ ...queue, severity: 'error' }], stalled: 1 })
  const row = page.locator('[data-check="operations"]')
  await expect(row).toHaveAttribute('data-state', 'critical')
  await expect(row.getByTestId('check-figure')).toHaveText('1 stalled')
  await shoot(page, '20-stalled')
})

test('three findings are shown, worst first, and the rest are behind a count', async ({ page }) => {
  await start(page, ADMIN, { findings: [syncFailing, queue, budget, database, fuse] })
  await expect(page.getByTestId('health-finding')).toHaveCount(3)
  await expect(page.getByTestId('health-finding').first()).toHaveAttribute('data-class', FUSE)
  // Failing sync is the Sync check's, not the storage check's.
  await expect(check(page, 'sync')).toHaveAttribute('data-state', 'warning')
  await expect(check(page, 'storage')).toHaveAttribute('data-state', 'healthy')
  await shoot(page, '03-many-findings')
  const more = page.getByRole('button', { name: 'Show 2 more' })
  await expect(more).toHaveAttribute('aria-expanded', 'false')
  await more.click()
  await expect(page.getByTestId('health-finding')).toHaveCount(5)
  await page.getByRole('button', { name: 'Show fewer' }).click()
  await expect(page.getByTestId('health-finding')).toHaveCount(3)
})

test('acknowledge, silence and turn back on, for an account that may', async ({ page }) => {
  const { sent } = await start(page, MANAGE, { findings: [fuse, database, silenced], silences: [retention] })
  await expect(row(page, 'system.db.pool_saturated').getByTestId('health-finding-state')).toHaveText(/Acknowledged by cooper/)
  await expect(row(page, silenced.class as string)).toHaveCount(0)

  const first = row(page, FUSE)
  await expect(first.getByRole('link', { name: 'Open the filesystem' })).toHaveAttribute('href', '/health/filesystem')
  await expect(row(page, 'system.db.pool_saturated').getByRole('button', { name: 'Acknowledge' })).toHaveCount(0)
  await first.getByRole('button', { name: 'Acknowledge' }).click()
  await expect(first.getByTestId('health-finding-state')).toHaveText(/Acknowledged by cooper/)
  expect(sent.find(f => f.command === 'health.finding.acknowledge')?.payload).toEqual({ class: FUSE })
  await expect(page.getByRole('link', { name: /all acknowledged or silenced/ })).toBeVisible()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/Nothing new/)

  await row(page, 'system.db.pool_saturated').getByRole('button', { name: 'Silence…' }).click()
  const dialog = page.getByTestId('health-silence-dialog')
  await expect(dialog.getByLabel('For how long')).toHaveValue('day')
  await dialog.getByLabel('For how long').selectOption({ label: '7 days' })
  await dialog.getByLabel('Note (optional)').fill('x'.repeat(501))
  await expect(dialog.getByRole('button', { name: 'Silence' })).toBeDisabled()
  await dialog.getByLabel('Note (optional)').fill('  Known: pool resized on Monday.  ')
  await dialog.getByRole('button', { name: 'Silence' }).click()
  await expect(dialog).toHaveCount(0)
  expect(sent.find(f => f.command === 'health.finding.silence')?.payload).toEqual({ class: 'system.db.pool_saturated', for_seconds: 604_800, note: 'Known: pool resized on Monday.' })
  // It is told to be quiet, not solved.
  await expect(page.locator('[data-testid="health-finding"][data-state="resolved"]')).toHaveCount(0)

  await page.locator('#health-silenced summary').click()
  await expect(silence(page, 'system.db.pool_saturated')).toContainText('Note: Known: pool resized on Monday.')
  await expect(silence(page, silenced.class as string)).toContainText(/Silenced by ana until /)
  await expect(silence(page, silenced.class as string)).toContainText('Active now')
  await expect(silence(page, 'system.retention.overdue')).toContainText('Not active now')
  await page.locator('#health-silenced').scrollIntoViewIfNeeded()
  await shoot(page, '04-silenced')
  await silence(page, 'system.retention.overdue').getByRole('button', { name: 'Turn back on' }).click()
  await expect(silence(page, 'system.retention.overdue')).toHaveCount(0)
  expect(sent.find(f => f.command === 'health.finding.unsilence')?.payload).toEqual({ class: 'system.retention.overdue' })
  expect(count(sent, 'health.subscribe')).toBeGreaterThan(0)
})

test('an account that may only view sees the states and no controls', async ({ page }) => {
  await start(page, VIEW, { findings: [fuse, database], silences: [retention] })
  await expect(row(page, 'system.db.pool_saturated').getByTestId('health-finding-state')).toHaveText(/Acknowledged by cooper/)
  await expect(page.locator('#health-attention').getByRole('button', { name: /Acknowledge|Silence|Turn back on/ })).toHaveCount(0)
  await page.locator('#health-silenced summary').click()
  await expect(page.locator('#health-silenced').getByRole('button')).toHaveCount(0)
  await row(page, FUSE).locator('[data-finding-title]').click()
  await expect(inspector(page)).toBeVisible()
  await expect(inspector(page).getByRole('button', { name: /Acknowledge|Silence/ })).toHaveCount(0)
})

test('the inspector says what, since when, by which rule and what to do; Escape and Back close it', async ({ page }) => {
  const { sent } = await start(page, MANAGE, { findings: [fuse, queue] })
  await row(page, FUSE).locator('[data-finding-title]').click()
  const panel = inspector(page)
  await expect(panel).toBeFocused()
  expect(inspected(page)).toBe(FUSE)
  await expect(panel.getByRole('heading', { level: 2 })).toHaveText('Files can’t be read or written')
  await expect(panel).toContainText(/Open since .* · opened 3 times in 7 days/)
  await expect(panel.getByTestId('inspector-evidence')).toContainText('4.8%')
  await expect(panel.getByTestId('inspector-evidence')).toContainText('reported above 2%')
  await expect(panel.getByTestId('inspector-chart')).toContainText('reported above 2%')
  await expect(panel.getByTestId('inspector-chart')).toContainText(/opened /)
  await expect(panel.getByTestId('inspector-subjects').getByRole('link', { name: 'Photos' })).toHaveAttribute('href', '/vaults/4')
  await expect(panel).toContainText('Read the log for the first error.')
  await expect(panel).toContainText('journalctl -u vaulthalla')
  // The title that flew here is gone, and the one it became is there.
  await expect(page.getByText('Files can’t be read or written', { exact: true })).toHaveCount(2)
  await shoot(page, '05-inspector')

  // The silence dialog is above it and takes Escape first.
  await panel.getByRole('button', { name: 'Silence…' }).click()
  await expect(page.getByTestId('health-silence-dialog')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('health-silence-dialog')).toHaveCount(0)
  await expect(panel).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(panel).toHaveCount(0)
  await expect.poll(() => inspected(page)).toBe(null)
  await expect(row(page, FUSE).getByRole('button').first()).toBeFocused()

  await row(page, FUSE).locator('[data-finding-title]').click()
  await expect(panel).toBeVisible()
  await page.goBack()
  await expect(panel).toHaveCount(0)
  await expect(header(page)).toBeVisible()
  expect(count(sent, 'health.finding.silence')).toBe(0)
})

test('a link opens the inspector; without evidence it shows what there is, and one that cleared says so', async ({ page }) => {
  const plain = { ...database, state: 'active', mark: null, message: 'All 16 database connections are in use.' }
  const { change } = await start(page, VIEW, { findings: [plain] }, `/health?finding=${plain.class}`)
  const panel = inspector(page)
  await expect(panel.getByRole('heading', { level: 2 })).toHaveText('Database pool is full')
  // The card's own reading of the metric, and no heading for what the server didn't send.
  await expect(panel.getByTestId('inspector-evidence')).toContainText('10')
  await expect(panel).not.toContainText(/What it is about|Common causes|What you can do|Open since|supplied|no data/i)
  await shoot(page, '06-inspector-older-server')
  await change({ findings: [] })
  await expect(panel).toContainText('The server doesn’t report this any more.')
  await page.keyboard.press('Escape')
  await expect(panel).toHaveCount(0)
  expect(new URL(page.url()).pathname).toBe('/health')
})

test('a finding that clears draws its check, says when, and gives its space back', async ({ page }) => {
  const { change } = await start(page, MANAGE, { findings: [fuse, queue] })
  await expect(row(page, FUSE)).toBeVisible()
  // Its card stays the one it was: it isn't taken away and unfolded again.
  await row(page, FUSE).evaluate(el => el.setAttribute('data-same', ''))
  await change({ findings: [queue] })
  await expect(row(page, FUSE)).toHaveAttribute('data-state', 'resolved')
  await expect(row(page, FUSE)).toHaveAttribute('data-same', '')
  await expect(row(page, FUSE)).toContainText(/Resolved at .*It was open for/)
  await shoot(page, '07-resolved')
  await expect(row(page, FUSE)).toHaveCount(0)
  await expect(row(page, 'system.operations.stalled')).toBeVisible()
})

test('a figure rolls when the server reports another one, not when it is asked again', async ({ page }) => {
  await page.addInitScript(() => {
    const w = window as unknown as { rolled: number }
    w.rolled = 0
    new MutationObserver(list => list.forEach(e => e.addedNodes.forEach(n => n instanceof Element && (n.matches('[data-rolling]') || n.querySelector('[data-rolling]')) && w.rolled++))).observe(document, { childList: true, subtree: true })
  })
  const { sent, change } = await start(page, VIEW)
  const figure = check(page, 'runtime').getByTestId('check-figure')
  await expect(figure).toHaveText('6 sessions')
  const asked = count(sent, 'stats.dashboard.overview')
  await change({})
  await expect.poll(() => count(sent, 'stats.dashboard.overview')).toBeGreaterThan(asked)
  await expect(figure).toHaveText('6 sessions')
  expect(await page.evaluate(() => (window as unknown as { rolled: number }).rolled)).toBe(0)
  await change({ sessions: 7 })
  await expect(figure).toHaveText('7 sessions')
  await expect(figure.locator('[data-rolling="up"]')).toHaveCount(1)
})

test('pins: at most three, kept on the account; a card layout from before is ignored', async ({ page }) => {
  const { sent, state } = await start(page, VIEW, { layout: { cards: [{ id: 'system.health', size: '4x1', variant: 'hero', visible: true, order: 0 }] } })
  await expect(page.getByTestId('health-pin')).toHaveCount(0)
  await page.getByRole('button', { name: 'Pin a trend' }).click()
  const dialog = page.getByTestId('health-pin-dialog')
  for (const name of ['Database size', 'Open sessions', 'Filesystem latency']) await dialog.getByRole('checkbox', { name: new RegExp(name) }).click()
  await expect(dialog.getByRole('checkbox', { name: /Database connections/ })).toBeDisabled()
  await expect(dialog.getByRole('status')).toHaveText('Unpin one to choose another.')
  await shoot(page, '08-pin-dialog')
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('health-pin')).toHaveCount(3)
  await expect.poll(() => state.layout).toEqual({
    cards: ['db_size_bytes', 'connections_active_ws', 'fuse_latency_avg_ms'].map((id, order) => ({ id, variant: 'trend', order })),
  })
  await page.locator('#health-pins').evaluate(el => el.scrollIntoView({ block: 'center' }))
  if (SHOTS) await page.locator('section', { has: page.locator('#health-pins') }).screenshot({ path: `${SHOTS}/09-pinned-section.png`, animations: 'disabled' })
  await shoot(page, '09-pinned')
  await page.reload()
  await expect(page.getByTestId('health-pin')).toHaveCount(3)
  await page.getByRole('button', { name: 'Unpin Database size' }).click()
  await expect(page.getByTestId('health-pin')).toHaveCount(2)
  expect(sent.filter(f => f.command === 'dashboard.preferences.update')).toHaveLength(4)
})

test('a server that goes away: the last readings stay, nothing claims to be healthy, and nothing loops', async ({ page }) => {
  const { stop, state } = await start(page, ADMIN, { findings: [queue] })
  await expect(check(page, 'runtime')).toHaveAttribute('data-state', 'healthy')
  await expect(page.getByTestId('health-live').locator('.animate-live')).toHaveCount(1)
  stop()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/Can’t reach the server/)
  await expect(header(page)).toHaveAttribute('data-state', 'unknown')
  await expect(page.getByTestId('health-live')).toHaveText(/Last reading/)
  await expect(page.getByTestId('health-live').locator('.animate-live')).toHaveCount(0)
  await expect(page.locator('[data-testid="health-check"][data-state="unknown"]')).toHaveCount(7)
  await expect(check(page, 'runtime')).toContainText('37 of 37 services running')
  // Not told as solved, either.
  await expect(page.locator('[data-testid="health-finding"][data-state="resolved"]')).toHaveCount(0)
  await shoot(page, '10-unreachable')
  state.down = false
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/1 thing needs attention/, { timeout: 30_000 })
})

test('the rows hold their place while the readings are on their way', async ({ page }) => {
  const { state } = await start(page, ADMIN, { hold: true })
  await expect(page.locator('[data-testid="health-check"][data-state="loading"]')).toHaveCount(7)
  await expect(page.locator('main')).not.toContainText(/checking/i)
  const tops = () => page.getByTestId('health-check').evaluateAll(rows => rows.map(r => Math.round(r.getBoundingClientRect().top)))
  const before = await tops()
  await shoot(page, '00-loading')
  state.hold = false
  await page.reload()
  await expect(check(page, 'cost')).toHaveAttribute('data-state', 'idle')
  expect(await tops()).toEqual(before)
})

test('the header folds into a bar on scroll, also with reduced motion', async ({ page }) => {
  await start(page, ADMIN, { findings: [fuse, syncFailing, queue] })
  await expect(page.getByTestId('health-finding')).toHaveCount(3)
  const p = () => header(page).evaluate(el => Number(el.style.getPropertyValue('--p')))
  await expect.poll(p).toBe(0)
  await page.mouse.move(600, 600)
  await page.mouse.wheel(0, 300)
  await expect.poll(p).toBe(1)
  // Under the top bar, 64 px of it left.
  await expect.poll(() => header(page).evaluate(el => Math.round(el.getBoundingClientRect().bottom))).toBe(120)
  await shoot(page, '11-scrolled')
})

test('reduced motion: nothing loops and the inspector is just there', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await start(page, ADMIN, { findings: [fuse] })
  await expect(header(page)).toHaveAttribute('data-state', 'critical')
  await expect.poll(() => page.evaluate(() => document.getAnimations().filter(a => a.effect?.getTiming().iterations === Infinity).length)).toBe(0)
  await row(page, FUSE).locator('[data-finding-title]').click()
  await expect(inspector(page)).toBeVisible()
  await expect(page.getByText('Files can’t be read or written', { exact: true })).toHaveCount(2)
})
