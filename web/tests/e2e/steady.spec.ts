import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { ADMIN, failures, queue, start, syncFailing, vault } from './helpers/healthServer'
import { NOW, OFFLINE, count, scriptWs, type Answer, type Frame, type ScriptedRole } from './helpers/scriptedWs'

// The console says what is so, and holds still while it does: a vault whose syncs fail isn't called healthy, what was read stays
// readable while the server is away, nothing moves under the pointer as a page loads, and an open folder follows the vault.
// A cancelled round and the Sync tab without a server are in sync.spec.ts.
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/steady.spec.ts            # no daemon
//     VAULTHALLA_E2E_SHOTS=<directory> keeps pictures.

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const shot = async (page: Page, name: string) => {
  if (process.env.VAULTHALLA_E2E_SHOTS) await page.screenshot({ path: `${process.env.VAULTHALLA_E2E_SHOTS}/${name}.png`, animations: 'disabled' })
}

// --- a vault whose syncs fail

const sync_state = (state: string, reason: string | null = null) => ({ state, since: state === 'ok' ? null : NOW - 7200, reason })
const FAILS = { ...vault(4, 'Photos'), sync_state: sync_state('failing', '[FSTask:initBins] S3 GET failed (HTTP 403): <Error><Message>Access Denied</Message></Error>') }
const STALLS = { ...vault(5, 'Family tapes'), sync_state: sync_state('stalling', 'b2: S3 request budget exceeded for PUT') }
const SYNCS = { ...vault(6, 'Documents'), sync_state: sync_state('ok') }
const row = (page: Page, name: string) => page.locator('tbody tr').filter({ hasText: name })

test('a vault whose syncs fail says so in the list and on its page, and storage is called storage', async ({ page }) => {
  await page.clock.install()
  const { sent, state } = await start(page, ADMIN, { vaults: [FAILS, STALLS, SYNCS] }, '/vaults')
  await expect(row(page, 'Documents')).toContainText('Storage healthy')
  await page.waitForTimeout(500)
  await shot(page, 'vaults-list')
  await expect(row(page, 'Photos').getByRole('link', { name: 'Sync failing' })).toHaveAttribute('href', '/vaults/4/sync')
  await expect(row(page, 'Family tapes').getByRole('link', { name: 'Sync stops early' })).toHaveAttribute('href', '/vaults/5/sync')
  await expect(row(page, 'Documents').getByRole('link', { name: /Sync/ })).toHaveCount(0)
  // One question for all of them.
  expect(count(sent, 'stats.vault.sync')).toBe(0)

  await row(page, 'Photos').getByRole('link', { name: 'Photos' }).click()
  const header = page.locator('main header').first()
  await expect(header).toContainText('Storage healthy')
  await shot(page, 'vault-header')
  await expect(header.getByRole('link', { name: 'Sync failing' })).toHaveAttribute('href', '/vaults/4/sync')
  // And why, in plain words, except over the Overview, whose own rows say it.
  await expect(header).toContainText('Since ')
  await expect(header).not.toContainText('Access Denied')
  await page.getByRole('link', { name: 'Access', exact: true }).click()
  await expect(header).toContainText('S3 GET failed (HTTP 403): Access Denied')
  // It is read again by itself.
  state.vaults = [{ ...FAILS, sync_state: sync_state('ok') }, STALLS, SYNCS]
  await page.clock.fastForward(31_000)
  await expect(header.getByRole('link', { name: 'Sync failing' })).toHaveCount(0)
})

test('an account that may not read Health is told of a vault that doesn’t sync as well, and why only where the server says so', async ({ page }) => {
  // Of its own vault it is told all; of another's only that it fails, as it may not read its runs.
  const other = { ...FAILS, id: 9, name: 'Studio', owner_id: 8, sync_state: sync_state('failing') }
  const { sent } = await start(page, ['admin.vaults.self.view', 'admin.vaults.user.view'], { vaults: [FAILS, other, SYNCS] }, '/vaults')
  await expect(row(page, 'Photos').getByRole('link', { name: 'Sync failing' })).toHaveAttribute('href', '/vaults/4/sync')
  await expect(row(page, 'Studio')).toContainText('Sync failing')
  await expect(row(page, 'Studio').getByRole('link', { name: 'Sync failing' })).toHaveCount(0)
  await expect(row(page, 'Documents')).not.toContainText('Sync')

  await row(page, 'Photos').getByRole('link', { name: 'Photos' }).click()
  const header = page.locator('main header').first()
  await expect(header.getByTestId('vault-sync-trouble')).toHaveText(/^Sync failingSince /)
  await page.getByRole('link', { name: 'Access', exact: true }).click()
  await expect(header.getByTestId('vault-sync-trouble')).toContainText(/Access Denied.*Since /)
  await page.goto('/vaults/9')
  await expect(header.getByTestId('vault-sync-trouble')).toHaveText(/^Sync failingSince /)
  await shot(page, 'vault-header-without-health')
  // None of it is asked of Health, which would refuse.
  expect(count(sent, 'health.findings.list')).toBe(0)
})

// --- a server that goes away

test('the findings stay while the server is away, marked as old, and nothing plays again when it is back', async ({ page }) => {
  const { state, stop } = await start(page, ADMIN, { findings: [queue, syncFailing] })
  const cards = page.getByTestId('health-finding')
  await expect(cards).toHaveCount(2)
  const checks = page.getByTestId('health-check').first()
  await page.waitForTimeout(600)
  const before = (await checks.boundingBox())!.y
  await cards.evaluateAll(all => all.forEach(el => el.setAttribute('data-same', '')))
  stop()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/Can’t reach the server/)
  await page.waitForTimeout(600)
  await shot(page, 'health-away')
  await expect(cards).toHaveCount(2)
  await expect(cards.first()).toContainText(/As of \d/)
  await expect(cards.first()).toContainText('Operations are stuck')
  expect((await checks.boundingBox())!.y).toBeCloseTo(before, 0)
  // Nothing of it can be done now.
  await expect(cards.first().locator('[inert]').getByRole('button', { name: 'Acknowledge' })).toHaveCount(1)
  state.down = false
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/2 things need attention/, { timeout: 30_000 })
  await expect(cards.first()).not.toContainText('As of')
  await expect(cards.first().locator('[inert]')).toHaveCount(0)
  await expect(page.locator('[data-testid="health-finding"][data-same]')).toHaveCount(2)
  await expect(page.locator('[data-testid="health-finding"][data-state="resolved"]')).toHaveCount(0)
  expect((await checks.boundingBox())!.y).toBeCloseTo(before, 0)
})

test('while the server is away nobody claims that the storage is healthy', async ({ page }) => {
  const { stop } = await start(page, ADMIN, { findings: [], vaults: [vault(6, 'Documents')] }, '/vaults')
  await expect(row(page, 'Documents')).toContainText('Storage healthy')
  stop()
  await expect(row(page, 'Documents')).toContainText('Storage unknown')
  await shot(page, 'vaults-away')
})

test('the Sync entry stands in the sidebar as the page is drawn, and moves nothing there when the server answers', async ({ page }) => {
  const progress = { now: NOW, vaults: [{ vault_id: 4, vault_name: 'Photos', interval: 300, enabled: true, remotes: [] }] }
  const all: Record<string, unknown> = { ...COST, 'meta.hello': hello(['sync.progress']), 'sync.progress.subscribe': progress }
  await answerAll(page, all, { 'sync.progress.subscribe': 900 })
  const nav = page.getByRole('navigation', { name: 'Main' })
  const sync = nav.getByRole('link', { name: 'Sync', exact: true })
  const below = nav.getByRole('link', { name: 'Devices' })
  await page.goto('/shares')
  await expect(sync).toBeVisible()
  const top = (await below.boundingBox())!.y
  await page.reload()
  await expect(below).toBeVisible()
  await page.waitForTimeout(400)
  expect((await below.boundingBox())!.y).toBeCloseTo(top, 0)
  await expect(sync).toBeVisible()
  // The last vault with a bucket is gone: the entry goes, and isn't there the next time.
  all['sync.progress.subscribe'] = { now: NOW, vaults: [] }
  await page.reload()
  await expect(sync).toHaveCount(0)
  await page.reload()
  await expect(below).toBeVisible()
  await expect(sync).toHaveCount(0)
})

test('a gateway that is turned off is off, and not starting', async ({ page }) => {
  const off = { running: true, configured: false, ready: false, host: '127.0.0.1', port: 39000, active_sessions: 0, total_requests: 0, failed_requests: 0 }
  await start(page, 'all', { also: { 's3.gateway.status': { status: off }, 's3.gateway.credentials.list': { credentials: [] }, 's3.gateway.buckets.list': { buckets: [] } } }, '/s3-gateway')
  await expect(page.getByText('The gateway is off.')).toBeVisible()
  await expect(page.getByText('Off', { exact: true })).toBeVisible()
  await expect(page.getByText('Starting')).toHaveCount(0)
  await shot(page, 'gateway-off')
})

// --- nothing moves while a page loads

interface Shift {
  value: number
  moved: string[]
}
// Every layout shift from the first paint on, except what follows a press.
const watchShifts = (page: Page) =>
  page.addInitScript(() => {
    const shifts: { value: number; moved: string[] }[] = []
    Object.assign(window, { shifts })
    new PerformanceObserver(list => {
      for (const e of list.getEntries() as unknown as { value: number; hadRecentInput: boolean; sources: { node: Node | null; previousRect: DOMRect; currentRect: DOMRect }[] }[])
        if (!e.hadRecentInput)
          shifts.push({ value: e.value, moved: e.sources.map(s => `${s.node?.textContent?.slice(0, 40)}: ${Math.round(s.previousRect.y)} to ${Math.round(s.currentRect.y)}`) })
    }).observe({ type: 'layout-shift', buffered: true })
  })
// Once nothing has moved for a while.
const shifted = async (page: Page, name: string) => {
  await page.waitForTimeout(1500)
  const all = await page.evaluate(() => (window as unknown as { shifts: Shift[] }).shifts)
  const sum = all.reduce((n, s) => n + s.value, 0)
  test.info().annotations.push({ type: 'layout shift', description: `${name}: ${sum.toFixed(4)}` })
  if (process.env.VAULTHALLA_E2E_SHOTS) console.log(`CLS ${name}: ${sum.toFixed(4)}`)
  return { sum, moved: all.map(s => `${s.value.toFixed(4)} ${s.moved.join(' | ')}`).join('\n') }
}
const SLOW = { 'stats.dashboard.overview': 150, 'health.findings.list': 350, 'stats.system.trends': 550, 'trash.server.get': 250, 'stats.system.health': 400 }

for (const [path, findings] of [
  ['/health', [queue, syncFailing]],
  ['/health/activity', [failures, queue]],
  ['/health/storage', [syncFailing]],
] as const)
  test(`${path}: findings that arrive move nothing`, async ({ page }) => {
    await watchShifts(page)
    await start(page, ADMIN, { findings: [...findings], drilldown: true, delay: SLOW }, path)
    await expect(page.getByTestId('health-finding')).toHaveCount(findings.length)
    await expect(page.getByTestId('health-live')).toHaveText('Live')
    const { sum, moved } = await shifted(page, path)
    expect(sum, moved).toBeLessThan(0.02)
  })

const hello = (capabilities: string[]) => ({ server: { name: 'vaulthalla', version: '1.45.0' }, protocol: { version: 3, min: 1, max: 3 }, capabilities, commands: [], contract: { contract_version: 3, contract_hash: 'x', ws_hash: 'x', models_hash: 'x' } })
const COST: Record<string, unknown> = {
  'meta.hello': hello([]),
  'stats.pricing.budget': { stats: { currency: 'USD', active_policies: 1, blocked_syncs_24h: 0, unacknowledged_notifications: 0, pending_overrides: 0, current_monthly_spend: null, projected_monthly_spend: null } },
  'pricing.budget.status': { policies: [], trends: [] },
  'pricing.notifications.list': { notifications: [], summary: {} },
  'pricing.budget.override.list': { overrides: [] },
  'storage.vault.list': { vaults: [vault(4, 'Photos')] },
}
// Answers each command of `all` after its own time.
const answerAll = (page: Page, all: Record<string, unknown>, after: Record<string, number> = {}, superAdmin: ScriptedRole = 'all') =>
  scriptWs(page, c => c in all, (f: Frame): Answer => ({ data: all[f.command], after: after[f.command] }), { superAdmin })

test('/cost: the sections take their places once', async ({ page }) => {
  await watchShifts(page)
  await answerAll(page, COST, { 'stats.pricing.budget': 100, 'pricing.budget.status': 400, 'pricing.notifications.list': 250, 'pricing.budget.override.list': 550, 'storage.vault.list': 300 })
  await page.goto('/cost')
  await expect(page.getByText('No override requests.')).toBeVisible()
  await expect(page.getByText('No open budget alerts.')).toBeVisible()
  const { sum, moved } = await shifted(page, '/cost')
  await shot(page, 'cost')
  expect(sum, moved).toBeLessThan(0.02)
})

test('the line about the setup never pushes a page that is there already', async ({ page }) => {
  const all: Record<string, unknown> = { ...COST, 'meta.hello': hello(['setup.guide']), 'setup.guide.state': { status: 'later', question: null }, 'setup.guide.update': { status: 'dismissed', question: null } }
  await watchShifts(page)
  await answerAll(page, all, { 'setup.guide.state': 900 })
  const notice = page.getByTestId('setup-guide-notice')
  const title = page.getByRole('heading', { level: 1 })
  await page.goto('/shares')
  await expect(title).toBeVisible()
  const top = (await title.boundingBox())!.y
  await page.waitForTimeout(1200)
  const first = await shifted(page, 'setup, first time')
  expect(first.sum, first.moved).toBeLessThan(0.02)
  expect((await title.boundingBox())!.y).toBe(top)
  // It comes with the next page.
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Devices' }).click()
  await expect(notice).toBeVisible()

  // From then on it is there as the page is drawn, before the server was asked.
  await page.reload()
  await expect(notice).toBeVisible()
  const again = await shifted(page, 'setup, known')
  await shot(page, 'setup-notice')
  expect(again.sum, again.moved).toBeLessThan(0.02)
  all['setup.guide.state'] = { status: 'dismissed', question: null }
  await notice.getByRole('button', { name: 'Don’t show again' }).click()
  await expect(notice).toHaveCount(0)
  await page.reload()
  await expect(title).toBeVisible()
  await expect(notice).toHaveCount(0)
})

// --- an open folder

const at = new Date((NOW - 900) * 1000).toISOString()
const entry = (id: number, name: string) => ({ id, name, path: `/${name}`, type: 'file', size_bytes: 10, mime_type: 'text/plain', created_at: at, updated_at: at })

const folder = async (page: Page, pushes: boolean) => {
  const world = { files: Array.from({ length: 40 }, (_, i) => entry(i + 1, `File ${String(i + 10)}.txt`)) }
  let push: (command: string, data: unknown) => void = () => undefined
  const sent = await scriptWs(page, c => /^(storage\.vault\.list|fs\.dir\.list|fs\.changes\.)/.test(c), frame => {
    if (frame.command === 'fs.dir.list') return { data: { vault: 'Family', path: '/', entry: null, files: world.files }, after: 120 }
    if (frame.command === 'storage.vault.list') return { data: { vaults: [vault(2, 'Family')] } }
    if (!pushes) return { error: 'You may not list this vault', code: 'denied' }
    return { data: frame.command === 'fs.changes.subscribe' ? { vault_ids: [2], refused: [] } : { vault_ids: [] } }
  }, { superAdmin: true, onSocket: p => (push = p) })
  await page.addInitScript(() => {
    const lit: string[] = []
    const arrived: string[] = []
    Object.assign(window, { lit, arrived })
    document.addEventListener('animationstart', e => e.animationName === 'arrived' && lit.push((e.target as Element).textContent!.slice(0, 20)), true)
    const animate = Element.prototype.animate
    Element.prototype.animate = function (frames, options) {
      if (JSON.stringify(frames).includes('translate')) arrived.push(this.getAttribute('role') ?? '')
      return animate.call(this, frames, options)
    }
  })
  await page.goto('/files/2')
  await expect(page.getByRole('option').first()).toBeVisible()
  return { world, sent, changed: () => push('fs.changed', { vault_id: 2, revision: Date.now() }) }
}
const hide = (page: Page, hidden: boolean) =>
  page.evaluate(h => {
    Object.defineProperty(document, 'hidden', { value: h, configurable: true })
    Object.defineProperty(document, 'visibilityState', { value: h ? 'hidden' : 'visible', configurable: true })
    document.dispatchEvent(new Event('visibilitychange'))
    window.dispatchEvent(new Event('visibilitychange'))
  }, hidden)

test('an open folder shows what was written through the mount, and keeps its place', async ({ page }) => {
  const { world, sent, changed } = await folder(page, true)
  const row = (name: string) => page.getByRole('option').filter({ hasText: name })
  await page.waitForTimeout(800)
  await page.mouse.move(700, 600)
  await page.mouse.wheel(0, 400)
  await expect.poll(() => page.evaluate(() => window.scrollY)).toBe(400)
  await row('File 20.txt').click({ position: { x: 600, y: 20 } })
  await expect(row('File 20.txt')).toHaveAttribute('aria-selected', 'true')
  await page.evaluate(() => void ((window as unknown as { arrived: string[] }).arrived.length = 0))

  const asked = count(sent, 'fs.dir.list')
  world.files = [...world.files, entry(99, 'File 21b.txt')]
  changed()
  changed()
  await expect(row('File 21b.txt')).toBeVisible({ timeout: 8_000 })
  await page.waitForTimeout(400)
  await shot(page, 'files-followed')
  expect(count(sent, 'fs.dir.list'), 'two changes at once are read once').toBe(asked + 1)
  await expect(row('File 20.txt')).toHaveAttribute('aria-selected', 'true')
  expect(await page.evaluate(() => window.scrollY)).toBe(400)
  // Only the new one is lit, and the folder doesn't come in again.
  const { lit, arrived } = await page.evaluate(() => {
    const { lit, arrived } = window as unknown as { lit: string[]; arrived: string[] }
    return { lit, arrived }
  })
  expect(lit).toEqual([expect.stringContaining('File 21b.txt')])
  expect(arrived).toEqual([])

  // What comes above the screen doesn't push down what is being read.
  const standing = (await row('File 20.txt').boundingBox())!.y
  world.files = [...world.files, entry(97, 'File 10a.txt'), entry(98, 'File 10b.txt')]
  changed()
  await expect.poll(() => page.evaluate(() => window.scrollY), { timeout: 8_000 }).toBe(504)
  expect((await row('File 20.txt').boundingBox())!.y).toBeCloseTo(standing, 0)
  world.files = world.files.filter(f => f.id < 97 || f.id === 99)
  changed()
  await expect.poll(() => page.evaluate(() => window.scrollY), { timeout: 8_000 }).toBe(400)
  expect((await row('File 20.txt').boundingBox())!.y).toBeCloseTo(standing, 0)

  // In a hidden tab nothing is read; what was missed is read on the way back.
  await hide(page, true)
  const resting = count(sent, 'fs.dir.list')
  world.files = world.files.slice(1)
  changed()
  await page.waitForTimeout(4_000)
  expect(count(sent, 'fs.dir.list')).toBe(resting)
  await hide(page, false)
  await expect.poll(() => count(sent, 'fs.dir.list')).toBe(resting + 1)
})

test('a selected file that is deleted elsewhere leaves nothing selected', async ({ page }) => {
  const { world, changed } = await folder(page, true)
  const all = page.getByRole('checkbox', { name: 'Select all' })
  await page.getByRole('option').filter({ hasText: 'File 11.txt' }).click({ position: { x: 600, y: 20 } })
  const some = () => all.evaluate((el: HTMLInputElement) => el.indeterminate)
  await expect.poll(some).toBe(true)
  world.files = world.files.filter(f => f.name !== 'File 11.txt')
  changed()
  await expect(page.getByRole('option').filter({ hasText: 'File 11.txt' })).toHaveCount(0, { timeout: 8_000 })
  await expect.poll(some).toBe(false)
  await expect(all).not.toBeChecked()
})

test('where the server tells of no changes, the folder is read again now and then', async ({ page }) => {
  await page.clock.install()
  const { world, sent } = await folder(page, false)
  const asked = count(sent, 'fs.dir.list')
  world.files = [...world.files, entry(99, 'File 10b.txt')]
  await page.clock.runFor(16_000)
  await expect(page.getByRole('option').filter({ hasText: 'File 10b.txt' })).toBeVisible()
  expect(count(sent, 'fs.dir.list')).toBe(asked + 1)
})

// --- the folded sidebar

test('in a low window the folded sidebar ends above the version, and its tips are whole', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 768 })
  await answerAll(page, {}, {}, 'all')
  await page.goto('/shares')
  await page.getByRole('button', { name: 'Collapse sidebar' }).click()
  await expect.poll(() => page.locator('aside').first().evaluate(el => el.getBoundingClientRect().width)).toBe(68)
  await shot(page, 'sidebar-768')
  const nav = page.getByRole('navigation', { name: 'Main' })
  const version = page.getByTitle('Web console version')
  // What is drawn at the version is the version.
  const covered = await version.evaluate(el => {
    const box = el.getBoundingClientRect()
    return [...document.querySelectorAll('nav[aria-label="Main"] a')].filter(a => {
      const r = a.getBoundingClientRect()
      const clip = a.closest('[data-rail-list]')?.getBoundingClientRect()
      return Math.min(r.bottom, clip?.bottom ?? Infinity) > box.top && r.top < box.bottom
    }).length
  })
  expect(covered).toBe(0)
  // All of them can be reached.
  const last = nav.getByRole('link').last()
  await last.scrollIntoViewIfNeeded()
  expect((await last.boundingBox())!.y + 36).toBeLessThanOrEqual((await version.boundingBox())!.y)
  await last.hover()
  const tip = nav.getByRole('tooltip').last()
  await expect(tip).toHaveCSS('opacity', '1')
  const box = (await tip.boundingBox())!
  expect(await page.evaluate(([x, y]) => document.elementsFromPoint(x, y).length > 0, [box.x + box.width - 4, box.y + 4])).toBe(true)
  await shot(page, 'sidebar-768-tip')
  // The page beside it can be pressed as before.
  await page.getByRole('button', { name: /Search or jump to/ }).click({ trial: true })
})
