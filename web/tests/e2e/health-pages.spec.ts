import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { NOW, OFFLINE, count } from './helpers/scriptedWs'
import { event } from './helpers/healthDetails'
import { ADMIN, FUSE, RECENT, VIEW, failures, fuse, finding, queue, shoot, silenced, start, syncFailing, vault } from './helpers/healthServer'

// The page of each part of the server's health, the trend explorer and the living header, on a scripted server:
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/health-pages.spec.ts

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const title = (page: Page) => page.getByRole('heading', { level: 1 })
const figures = (page: Page) => page.getByTestId('health-figure')
const section = (page: Page, name: string) => page.getByTestId('health-disclosure').filter({ has: page.getByRole('button', { name: new RegExp(`^${name}`) }) })
const explorer = (page: Page) => page.getByTestId('trend-explorer')
const params = (page: Page) => Object.fromEntries(new URL(page.url()).searchParams)

const openAll = async (page: Page) => {
  const buttons = page.locator('[data-testid="health-disclosure"][data-open="false"] button[aria-expanded="false"]')
  while (await buttons.count()) await buttons.first().click()
  await expect(page.locator('[data-testid="health-disclosure"] .skeleton')).toHaveCount(0)
}
// Neither the page nor a table inside it is wider than the window.
const fits = async (page: Page) => {
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0)
  expect(await page.locator('table').evaluateAll(all => all.filter(t => t.scrollWidth > t.parentElement!.clientWidth + 1).map(t => t.textContent?.slice(0, 60)))).toEqual([])
}

const PAGES = [
  { id: 'runtime', says: 'All 37 services are running', figures: ['Open sessions', 'Jobs waiting for a worker', 'Sessions not signed in'], more: ['All services', 'Components and protocols', 'Worker pools', 'Open sessions', 'S3 gateway'], asks: 'stats.system.threadpools' },
  { id: 'filesystem', says: 'Nothing failed in the last hour', figures: ['Failed operations', 'Operations', 'Average latency', 'Reads answered from cache'], more: ['Every operation', 'Errors by kind', 'Filesystem cache', 'Preview cache'], asks: 'stats.system.fuse' },
  { id: 'storage', says: /508 GB of 1 TB is free/, figures: ['Free on this server’s disk', 'In the trash', 'Cached files'], more: ['All vaults', 'Disk and trash', 'Cleanup'], asks: 'stats.system.storage' },
  { id: 'database', says: 'Connected, with 10 of 100 connections in use', figures: ['Connections in use', 'Oldest open transaction', 'Size', 'Reads answered from cache'], more: ['Every reading', 'Largest tables', 'Vaulthalla’s connection pool'], asks: 'stats.system.db' },
  { id: 'activity', says: 'Nothing failed in 24 hours', figures: ['Running', 'Waiting', 'Failed'], more: ['Failed and cancelled operations', 'Operations by kind and result', 'Uploads through share links', 'Every trend'], asks: 'stats.system.operations' },
]

for (const [i, p] of PAGES.entries())
  test(`${p.id}: a sentence, a few figures, and the rest on request`, async ({ page }) => {
    const { sent } = await start(page, ADMIN, {}, `/health/${p.id}`)
    await expect(title(page)).toContainText(p.says)
    await expect(page.getByTestId('health-header')).toHaveAttribute('data-state', 'healthy')
    await expect(figures(page).getByRole('heading')).toHaveText(p.figures)
    // Every figure has its time.
    for (const figure of await figures(page).all()) await expect(figure).toContainText(/now|in the last|at \d/)
    await expect(page.getByTestId('health-disclosure').getByRole('heading', { level: 3 })).toContainText(p.more)
    // What nobody opened isn't asked for.
    expect(count(sent, p.asks)).toBe(0)
    await fits(page)
    await shoot(page, `2${i}-${p.id}`)
    await openAll(page)
    expect(count(sent, p.asks)).toBeGreaterThan(0)
    await fits(page)
    await page.setViewportSize({ width: 390, height: 844 })
    await fits(page)
    await page.evaluate(() => window.scrollTo(0, 0))
    await expect(page.getByRole('navigation', { name: 'Sections' }).locator('[aria-current=page]')).toBeInViewport({ ratio: 0.9 })
    if (process.env.VAULTHALLA_E2E_SHOTS) {
      await page.evaluate(() => window.scrollTo(0, 0))
      await page.waitForTimeout(300)
      await page.screenshot({ path: `${process.env.VAULTHALLA_E2E_SHOTS}/2${i}-${p.id}-open-390.png`, fullPage: true, animations: 'disabled' })
      await page.setViewportSize({ width: 1280, height: 900 })
      await page.waitForTimeout(300)
      await page.screenshot({ path: `${process.env.VAULTHALLA_E2E_SHOTS}/2${i}-${p.id}-open-1280.png`, fullPage: true, animations: 'disabled' })
    }
  })

test('a page leads with its finding and says why; a finding of another part isn’t here', async ({ page }) => {
  await start(page, ADMIN, { findings: [fuse, queue] }, '/health/filesystem')
  await expect(title(page)).toContainText('Files can’t be read or written')
  await expect(page.getByTestId('health-header')).toHaveAttribute('data-state', 'critical')
  await expect(page.getByTestId('health-finding')).toHaveCount(1)
  const why = page.getByTestId('health-finding-why')
  await expect(why).toContainText('4.8%')
  await expect(why).toContainText('reported above 2%')
  await expect(why).toContainText('EIO: 412 operations, mostly reads')
  // No way to the page one is on.
  await expect(page.getByTestId('health-finding').getByRole('link', { name: 'Open the filesystem' })).toHaveCount(0)
  await shoot(page, '30-filesystem-finding')
  await page.locator('[data-finding-title]').click()
  await expect(page.getByTestId('health-inspector')).toBeVisible()
  expect(params(page)).toEqual({ finding: FUSE })
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('health-inspector')).toHaveCount(0)
})

test('findings about syncs are on the Storage page, where the server’s links lead', async ({ page }) => {
  await start(page, ADMIN, { findings: [syncFailing] }, '/health/storage')
  await expect(title(page)).toContainText('A vault is not syncing')
  await expect(page.getByTestId('health-finding')).toHaveCount(1)
})

test('links to a section open it, and the database’s old place leads to its page', async ({ page }) => {
  await start(page, ADMIN, {}, '/health/storage#trash')
  await expect(section(page, 'Disk and trash')).toHaveAttribute('data-open', 'true')
  await expect(page.getByTestId('server-trash')).toBeVisible()
  await expect(section(page, 'All vaults')).toHaveAttribute('data-open', 'false')
  await page.goto('/health/storage#database')
  await expect(page).toHaveURL(/\/health\/database$/)
})

test('the database’s cache is shown and never a warning', async ({ page }) => {
  await start(page, ADMIN, {}, '/health/database')
  await expect(figures(page).last()).toContainText('in the last hour')
  await openAll(page)
  await expect(page.getByTestId('health-page')).toContainText('never a warning')
  await expect(page.locator('[data-testid="health-page"] .text-warn, [data-testid="health-page"] .text-danger')).toHaveCount(0)
})

test('failed operations are open when they are the problem', async ({ page }) => {
  await start(page, ADMIN, { findings: [finding('system.operations.failed_recent', { class_title: 'Operations failed in the last day' })] }, '/health/activity')
  await expect(section(page, 'Failed and cancelled')).toHaveAttribute('data-open', 'true')
  await expect(page.getByTestId('health-failures')).toContainText('The destination already has a file with this name')
})

test('going from page to page keeps the header and asks for the trends only once', async ({ page }) => {
  const { sent } = await start(page, ADMIN)
  await expect(title(page)).toContainText('All is well')
  await expect(page.locator('[data-testid="health-check"] svg polyline, [data-testid="health-check"] svg path').first()).toBeVisible()
  const asked = count(sent, 'stats.system.trends')
  await page.evaluate(() => document.querySelector('[data-testid="health-header"]')!.setAttribute('data-same', ''))
  await page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name: 'Runtime' }).click()
  await expect(title(page)).toContainText('All 37 services are running')
  await expect(page.locator('[data-testid="health-header"][data-same]')).toHaveCount(1)
  expect(count(sent, 'stats.system.trends')).toBe(asked)
})

test('a server that goes away leaves the page readable and claims nothing', async ({ page }) => {
  const { stop } = await start(page, ADMIN, {}, '/health/runtime')
  await expect(figures(page).first()).toContainText('6')
  stop()
  await expect(title(page)).toContainText('Can’t reach the server')
  await expect(figures(page).first()).toContainText('6')
  await expect(page.getByTestId('health-header')).not.toContainText('Up ')
})

// --- the explorer

test('a figure opens its metric large; ranges, a second metric and a pin; Back closes it', async ({ page }) => {
  const { sent, state } = await start(page, ADMIN, { findings: [fuse] }, '/health/filesystem')
  await figures(page).first().getByRole('button').click()
  const box = explorer(page)
  await expect(box.getByRole('heading', { name: 'Failed filesystem operations' })).toBeVisible()
  expect(params(page)).toEqual({ trend: 'fuse_error_rate' })
  await expect(box.getByTestId('explorer-value')).toHaveText(/^4\.\d%$/)

  // What happened to it, and nothing about the database.
  await expect(box.getByTestId('chart-moment')).toHaveCount(4)
  await expect(box.getByTestId('chart-open')).toHaveCount(2)
  await expect(box.getByTestId('explorer-moments').getByRole('listitem')).toHaveText([/read or written opened/, /The server started/, /cleared/, /opened/])
  await expect(box.getByTestId('explorer-notes')).toContainText(/No readings between .* and /)
  await shoot(page, '40-explorer')

  await box.getByLabel('Compare with').selectOption({ label: 'Filesystem latency' })
  await expect(box.getByTestId('explorer-compare')).toContainText('Filesystem latency')
  expect(params(page)).toEqual({ trend: 'fuse_error_rate', with: 'fuse_latency_avg_ms' })
  // One crosshair over both, with exact values.
  await box.getByTestId('explorer-chart').scrollIntoViewIfNeeded()
  const chart = (await box.getByTestId('explorer-chart').boundingBox())!
  await page.mouse.move(chart.x + chart.width * 0.4, chart.y + 100)
  await expect(box.getByTestId('chart-reading')).toHaveCount(2)
  await expect(box.getByTestId('chart-reading').first()).toContainText(/0\.\d\d%/)
  await expect(box.getByTestId('chart-reading').last()).toContainText(/0\.\d\d ms/)
  // In the gap there is nothing to read.
  await page.mouse.move(chart.x + 52 + (chart.width - 62) * (13.5 / 24), chart.y + 100)
  await expect(box.getByTestId('chart-reading').first()).toContainText(/%/)
  if (process.env.VAULTHALLA_E2E_SHOTS) {
    await page.mouse.move(chart.x + chart.width * 0.86, chart.y + 100)
    await page.waitForTimeout(700)
    await page.screenshot({ path: `${process.env.VAULTHALLA_E2E_SHOTS}/41-explorer-compare-1280.png` })
  }

  await box.getByRole('radio', { name: '30 days' }).click()
  await expect.poll(() => sent.some(f => f.command === 'stats.system.trends' && f.payload?.window_hours === 720)).toBe(true)
  await expect(box.getByTestId('explorer-numbers')).toContainText('of 718 readings')
  expect(params(page)).toMatchObject({ range: '30d', trend: 'fuse_error_rate' })
  await box.getByRole('radio', { name: '1 hour' }).click()
  await expect(box.getByTestId('explorer-numbers')).toContainText('of 12 readings')
  // Once per range: the server writes each look at the events into its audit trail.
  expect(count(sent, 'health.events.list')).toBe(3)

  await box.getByRole('button', { name: 'Pin to overview' }).click()
  await expect(box.getByRole('button', { name: 'Unpin' })).toBeVisible()
  expect(state.layout).toEqual({ cards: [{ id: 'fuse_error_rate', variant: 'trend', order: 0 }] })

  await page.goBack()
  await expect(box).toHaveCount(0)
  expect(new URL(page.url()).pathname).toBe('/health/filesystem')
})

test('the explorer opens from its link, says since when a series is recorded, and Escape leaves the page', async ({ page }) => {
  await start(page, VIEW, {}, '/health?trend=db_size_bytes&range=30d')
  const box = explorer(page)
  await expect(box.getByRole('heading', { name: 'Database size' })).toBeVisible()
  await expect(box.getByRole('radio', { name: '30 days' })).toBeChecked()
  await expect(box.getByTestId('explorer-notes')).toContainText('Recorded since')
  await shoot(page, '42-explorer-30d')
  await page.keyboard.press('Escape')
  await expect(box).toHaveCount(0)
  expect(params(page)).toEqual({})
})

test('the arrow keys move the crosshair', async ({ page }) => {
  await start(page, VIEW, {}, '/health?trend=fuse_latency_avg_ms')
  const chart = explorer(page).getByTestId('explorer-chart').getByRole('img')
  await chart.focus()
  await page.keyboard.press('ArrowLeft')
  const first = await explorer(page).getByTestId('chart-reading').textContent()
  await page.keyboard.press('ArrowLeft')
  await expect(explorer(page).getByTestId('chart-reading')).not.toHaveText(first!)
})

test('an older server has no list of events: the open finding is marked, and nothing is missing', async ({ page }) => {
  const { sent } = await start(page, VIEW, { findings: [fuse], events: false }, '/health?trend=fuse_error_rate')
  await expect(explorer(page).getByTestId('chart-moment')).toHaveCount(1)
  await expect(explorer(page).getByTestId('chart-open')).toHaveCount(1)
  expect(count(sent, 'health.events.list')).toBe(0)
})

test('a metric this server doesn’t record says so', async ({ page }) => {
  await start(page, VIEW, {}, '/health?trend=nothing_like_it')
  await expect(explorer(page)).toContainText('This metric isn’t recorded')
  await explorer(page).getByLabel('Metric').selectOption({ label: 'Database size' })
  await expect(explorer(page).getByRole('heading', { name: 'Database size' })).toBeVisible()
})

test('sparklines, pinned trends, the inspector and the list of every trend all lead there', async ({ page }) => {
  await start(page, VIEW, { findings: [fuse], layout: { cards: [{ id: 'db_size_bytes', variant: 'trend', order: 0 }] } })
  await page.locator('[data-check="runtime"]').getByRole('button', { name: /Open sessions/ }).click()
  await expect(explorer(page)).toHaveAttribute('data-trend', 'connections_active_ws')
  await page.keyboard.press('Escape')
  await page.getByTestId('health-pin').getByRole('button', { name: 'Database size', exact: true }).click()
  await expect(explorer(page)).toHaveAttribute('data-trend', 'db_size_bytes')
  await page.keyboard.press('Escape')
  await expect(explorer(page)).toHaveCount(0)
  await page.locator('[data-finding-title]').click()
  await page.getByTestId('inspector-chart').getByRole('button').click()
  await expect(explorer(page)).toHaveAttribute('data-trend', 'fuse_error_rate')
  // Escape closes the upper one only.
  await page.keyboard.press('Escape')
  await expect(explorer(page)).toHaveCount(0)
  await expect(page.getByTestId('health-inspector')).toBeVisible()
  await page.goto('/health/activity#trends')
  await page.getByTestId('health-trends').getByRole('button', { name: /Filesystem latency/ }).click()
  await expect(explorer(page)).toHaveAttribute('data-trend', 'fuse_latency_avg_ms')
})

// --- from a finding to its records (capability health.drilldown)

const drill = { findings: [failures], drilldown: true, details: RECENT }

test('a band behind the line where the server kept the range, and the numbers count it', async ({ page }) => {
  await start(page, ADMIN, drill, '/health?trend=fuse_latency_avg_ms')
  const box = explorer(page)
  const band = box.getByTestId('chart-band').locator('path')
  await expect(band).not.toHaveCount(0)
  // The first hours have none: the band begins where the ranges do.
  const plot = (await box.getByTestId('explorer-chart').boundingBox())!
  expect((await band.first().boundingBox())!.x).toBeGreaterThan(plot.x + plot.width * 0.3)
  await expect(box.getByTestId('explorer-notes')).toContainText('from the lowest to the highest')
  await page.mouse.move(plot.x + plot.width * 0.9, plot.y + 100)
  await expect(box.getByTestId('chart-reading')).toContainText(/\d\.\d\d ms to \d\.\d\d ms/)
  await shoot(page, '60-explorer-band')
})

test('failed operations are bars, and their number is how many', async ({ page }) => {
  await start(page, ADMIN, drill, '/health?trend=operations_failed')
  const box = explorer(page)
  await expect(box.getByTestId('explorer-value')).toHaveText('7')
  await expect(box.getByTestId('chart-bar')).toHaveCount(3)
  await expect(box.getByTestId('chart-band')).toHaveCount(0)
  await expect(box.getByTestId('explorer-numbers')).toContainText('Most in one bar')
  await shoot(page, '61-explorer-bars')
  await box.getByRole('radio', { name: '30 days' }).click()
  await expect(box.getByTestId('explorer-value')).toHaveText('7')
})

test('a server that just started: its one bar is drawn, and nothing is read in the future', async ({ page }) => {
  await start(page, ADMIN, { ...drill, young: true }, '/health?trend=operations_failed')
  const box = explorer(page)
  await expect(box.getByTestId('explorer-value')).toHaveText('10')
  await expect(box.getByTestId('chart-bar')).toHaveCount(1)
  await expect(box.getByTestId('explorer-notes')).toContainText('Recorded since')
  await expect(box.getByTestId('explorer-notes')).not.toContainText('No readings')
  await expect(box.getByTestId('explorer-numbers')).toContainText('of 1')
  await shoot(page, '66-explorer-young')
  // A line of one reading is a dot where it was read.
  await page.goto('/health?trend=fuse_latency_avg_ms')
  await expect(box.getByTestId('explorer-numbers')).toContainText('of 1 reading')
  await expect(box.getByTestId('explorer-numbers')).not.toContainText('of 1 readings')
})

test('the inspector’s day is a whole day, with its hours', async ({ page }) => {
  await start(page, ADMIN, { ...drill, findings: [fuse] }, `/health?finding=${FUSE}`)
  const chart = page.getByTestId('inspector-chart')
  await expect(chart.locator('svg').first()).toBeVisible()
  await expect(chart.locator('svg text').filter({ hasText: /AM|PM/ }).first()).toBeVisible()
})

test('what is the same of several vaults is said once, and in plain words', async ({ page }) => {
  const xml = '[FSTask:initBins] S3 GET failed (HTTP 403): <?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>'
  const subjects = [4, 5].map(id => ({ kind: 'vault', id: String(id), name: `Vault ${id}`, reason: 'sync_failed', detail: xml, at: null, record_id: null }))
  await start(page, ADMIN, { findings: [{ ...syncFailing, subjects }] }, '/health/storage')
  await expect(page.getByTestId('health-finding-why').getByRole('listitem')).toHaveText(['Vault 4, Vault 5: S3 GET failed (HTTP 403): Access Denied'])
  await page.locator('[data-finding-title]').click()
  const about = page.getByTestId('inspector-subjects')
  await expect(about.getByText('Access Denied')).toHaveCount(1)
  await expect(about.getByRole('link', { name: 'Vault 5' })).toHaveAttribute('href', '/vaults/5/sync')
})

test('a pinned count has bars as well, and the list of every trend says how many', async ({ page }) => {
  await start(page, ADMIN, { ...drill, layout: { cards: [{ id: 'operations_failed', variant: 'trend', order: 0 }] } })
  const pin = page.getByTestId('health-pin')
  await expect(pin.getByTestId('chart-bar')).toHaveCount(3)
  await expect(pin).toContainText('7')
  await pin.scrollIntoViewIfNeeded()
  if (process.env.VAULTHALLA_E2E_SHOTS) await pin.screenshot({ path: `${process.env.VAULTHALLA_E2E_SHOTS}/65-pinned-bars.png`, animations: 'disabled' })
  await page.goto('/health/activity#trends')
  await expect(page.getByTestId('health-trends').getByRole('button', { name: /^Failed operations over time/ })).toContainText('7')
})

test('a failed sync in the event lane opens its run; several in a row are one line', async ({ page }) => {
  await start(page, ADMIN, drill, '/health?trend=operations_failed')
  const list = explorer(page).getByTestId('explorer-moments')
  await expect(list.getByRole('link', { name: /A sync of Photos failed/ })).toHaveAttribute('href', '/vaults/4/sync?run=914')
  await expect(list.getByRole('link', { name: /4 syncs of Family tapes failed/ })).toHaveAttribute('href', '/vaults/5/sync?run=905')
  await explorer(page).locator('[data-kind="sync_failed"]').first().click()
  await expect(page).toHaveURL(/\/vaults\/4\/sync\?run=914$/)
})

test('a changed configuration is told with who changed what, and marked on every chart', async ({ page }) => {
  const changes = [
    event('config_changed', NOW - 7.2 * 3600, { action: 'trash.server.set', actor: 'cooper', message: '[trash] cooper set the trash of this server: keep 30d, max_size 5% -> keep 24h, max_size 5%' }),
    event('config_changed', NOW - 12 * 3600, { action: 'vault.settings.change', actor: 'ana', vault_id: 4, message: "[ops::vaults] ana changed vault 'Photos' (4): local_limit from not set to 20GB" }),
    // Saved in several steps within a minute: one mark, three lines.
    ...[0, 20, 40].map(s => event('config_changed', NOW - 20 * 3600 - s, { action: 'ops.config', message: `[ops::config] sharing step ${s}` })),
  ]
  await start(page, ADMIN, { ...drill, findings: [fuse], changes }, '/health?trend=fuse_error_rate')
  const list = explorer(page).getByTestId('explorer-moments')
  await expect(list).toContainText('cooper set the trash of this server: keep 30d, max_size 5% -> keep 24h, max_size 5%')
  await expect(list).toContainText("ana changed vault 'Photos' (4): local_limit from not set to 20GB")
  await expect(list).not.toContainText('[')
  await expect(list.getByText(/^sharing step/)).toHaveCount(3)
  await expect(explorer(page).locator('[data-testid="chart-moment"][data-kind="configured"]')).toHaveCount(3)
  await expect(explorer(page)).not.toContainText('can’t see configuration changes')
  await shoot(page, '67-explorer-changes')
})

test('an account that can’t see configuration changes is told so', async ({ page }) => {
  await start(page, VIEW, { ...drill, omitted: ['config_changed'] }, '/health?trend=fuse_error_rate')
  await expect(explorer(page)).toContainText('This account can’t see configuration changes.')
  await shoot(page, '68-explorer-omitted')
})

test('a vault this account may not open is a name, not a link', async ({ page }) => {
  const subjects = [4, 5].map(id => ({ kind: 'vault', id: String(id), name: `Vault ${id}`, reason: id === 4 ? 'over_local_limit' : 'sync_failed', detail: null, at: null, record_id: null }))
  // Vault 5 is listed for it, but the sync readings are its owner's.
  const { sent } = await start(page, VIEW, { ...drill, findings: [{ ...syncFailing, subjects }], vaults: [vault(5, 'Family tapes', 1)] }, `/health?finding=${syncFailing.class}`)
  const about = page.getByTestId('inspector-subjects')
  await expect(about).toContainText('Vault 4')
  // Asked at least once: the dev server mounts twice, a production build once.
  await expect.poll(() => count(sent, 'storage.vault.list')).toBeGreaterThan(0)
  await expect(about.getByRole('link')).toHaveCount(0)
  await page.goto('/health?trend=operations_failed')
  const list = explorer(page).getByTestId('explorer-moments')
  await expect(list).toContainText('A sync of Photos failed')
  await expect(list).toContainText('4 syncs of Family tapes failed')
  await expect(list.getByRole('link')).toHaveCount(0)
  await explorer(page).locator('[data-kind="sync_failed"]').first().click()
  await expect(page).toHaveURL(/trend=operations_failed/)
  await page.goto('/health/storage')
  await section(page, 'All vaults').getByRole('button').first().click()
  await expect(section(page, 'All vaults').getByRole('link', { name: 'Family tapes' })).toBeVisible()
  await expect(section(page, 'All vaults')).toContainText('Photos')
  await expect(section(page, 'All vaults').getByRole('link', { name: 'Photos' })).toHaveCount(0)
})

test('the inspector of failed operations shows when they failed', async ({ page }) => {
  await start(page, ADMIN, { ...drill, findings: [failures] }, `/health?finding=${failures.class}`)
  const chart = page.getByTestId('inspector-chart')
  await expect(chart).toContainText('Failed operations over time')
  await expect(chart.getByTestId('chart-bar')).toHaveCount(3)
  await shoot(page, '69-inspector-bars')
  // A server that doesn't record it has the count of each moment.
  await start(page, ADMIN, { findings: [failures] }, `/health?finding=${failures.class}`)
  await expect(chart).toContainText('Failed operations in 24 hours')
  await expect(chart.getByTestId('chart-bar')).toHaveCount(0)
})

test('a failed operation in the inspector leads to its record', async ({ page }) => {
  await start(page, ADMIN, drill, `/health?finding=${failures.class}`)
  const subjects = page.getByTestId('inspector-subjects')
  await expect(subjects.getByRole('link')).toHaveCount(3)
  await shoot(page, '62-inspector')
  await subjects.getByRole('link', { name: /^Move/ }).click()
  await expect(page).toHaveURL(/\/health\/activity#failure-operation-412$/)
  await expect(page.getByTestId('health-inspector')).toHaveCount(0)
  const row = page.getByTestId('health-failures').locator('[aria-current="true"]')
  await expect(row).toContainText('/Photos/2026/12/IMG_4410.HEIC')
  await expect(row).toBeInViewport()
  await shoot(page, '63-failure')
  // One the list of the latest no longer has: what the finding knows of it.
  await page.goto('/health/activity#failure-operation-377')
  await page.reload()
  await expect(page.getByTestId('health-failure-elsewhere')).toContainText('No space left on device')
  await shoot(page, '64-failure-older')
  await page.goto('/health/activity#failure-operation-1')
  await page.reload()
  await expect(page.getByTestId('health-failure-elsewhere')).toContainText('no longer among the latest ones')
})

test('a server without the drill-down shows what it did', async ({ page }) => {
  await start(page, ADMIN, { findings: [{ ...failures, subjects: ((failures as Record<string, unknown>).subjects as object[]).map(s => ({ ...s, record_id: undefined })) }] }, `/health?finding=${failures.class}`)
  await expect(page.getByTestId('inspector-subjects')).toContainText('Move')
  await expect(page.getByTestId('inspector-subjects').getByRole('link')).toHaveCount(0)
  await page.goto('/health?trend=fuse_latency_avg_ms')
  await expect(explorer(page).getByTestId('explorer-numbers')).toBeVisible()
  await expect(explorer(page).getByTestId('chart-band')).toHaveCount(0)
  await expect(explorer(page).locator('[data-kind="sync_failed"]')).toHaveCount(0)
})

// --- the living header

const gate = (page: Page) => page.getByTestId('living-gate')
// Playwright's own browser may have no graphics card: then there is a picture and no canvas, and that is what is checked.
const hasGpu = (page: Page) => page.evaluate(() => document.createElement('canvas').getContext('webgl', { failIfMajorPerformanceCaveat: true }) !== null)

test('the header lives: it runs, rests while the page scrolls or is folded, and stands still without a server', async ({ page }) => {
  const { stop } = await start(page, ADMIN, { findings: [fuse, queue, syncFailing] })
  await expect(gate(page)).toHaveCount(1)
  test.skip(!(await hasGpu(page)), 'no WebGL on a graphics card here')
  await expect(gate(page)).toHaveAttribute('data-living', 'running')
  await page.mouse.move(600, 600)
  await page.mouse.wheel(0, 400)
  await expect(gate(page)).toHaveAttribute('data-living', 'still')
  await page.waitForTimeout(500)
  await expect(gate(page)).toHaveAttribute('data-living', 'still')
  await page.mouse.wheel(0, -400)
  await expect(gate(page)).toHaveAttribute('data-living', 'running')
  stop()
  await expect(gate(page)).toHaveAttribute('data-living', 'still')
})

test('reduced motion: one still picture', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await start(page, ADMIN)
  await expect(gate(page)).toHaveCount(1)
  test.skip(!(await hasGpu(page)), 'no WebGL on a graphics card here')
  await expect(gate(page)).toHaveAttribute('data-living', 'still')
  await expect(gate(page).locator('canvas')).toHaveCount(1)
})

test('without WebGL the picture stands alone', async ({ page }) => {
  await page.addInitScript(() => {
    HTMLCanvasElement.prototype.getContext = () => null
  })
  await start(page, ADMIN)
  await expect(gate(page)).toHaveCount(1)
  await expect(gate(page).locator('canvas')).toHaveCount(0)
  await expect(page.getByTestId('health-header').locator('img')).toBeVisible()
})

test('silenced findings of a part are told at the end of its page', async ({ page }) => {
  await start(page, ADMIN, { findings: [{ ...silenced, class: 'system.db.warning', card_id: 'system.db' }] }, '/health/database')
  await expect(title(page)).toContainText('Nothing new')
  await expect(page.locator('#health-silenced')).toContainText('1 silenced')
})
