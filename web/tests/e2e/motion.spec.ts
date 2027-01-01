import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { ADMIN, fuse, MANAGE, start } from './helpers/healthServer'
import { NOW, OFFLINE, count, scriptWs } from './helpers/scriptedWs'

// The rules every motion follows (web/src/components/shell/PageMotion.tsx and the components' own): the same answer again plays
// nothing, a real change plays once, what comes says from where, and nothing loops without a server or in a hidden tab.
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/motion.spec.ts            # no daemon

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

interface Played {
  name: string // of a CSS animation, or the first keyframe of a scripted one
  on: string
}
// Everything that starts to move, from the first paint on.
const record = (page: Page) =>
  page.addInitScript(() => {
    const played: { name: string; on: string }[] = []
    Object.assign(window, { played })
    const on = (el: Element) => (el.getAttribute('data-testid') ?? el.textContent ?? '').trim().slice(0, 40)
    document.addEventListener('animationstart', e => played.push({ name: e.animationName, on: on(e.target as Element) }), true)
    const animate = Element.prototype.animate
    Element.prototype.animate = function (frames, options) {
      played.push({ name: JSON.stringify(Array.isArray(frames) ? frames[0] : frames), on: on(this) })
      return animate.call(this, frames, options)
    }
  })
const played = (page: Page) => page.evaluate(() => (window as unknown as { played: Played[] }).played)
const forget = (page: Page) => page.evaluate(() => void ((window as unknown as { played: Played[] }).played.length = 0))
// Until nothing new has started for a while.
const quiet = async (page: Page) => {
  let before = -1
  await expect.poll(async () => {
    const now = (await played(page)).length
    const same = now === before
    before = now
    return same
  }, { intervals: [500] }).toBe(true)
}

test('the same answer again plays nothing, a real change plays once', async ({ page }) => {
  await record(page)
  const { sent, change } = await start(page, MANAGE, { findings: [fuse] })
  await expect(page.getByTestId('health-finding')).toHaveCount(1)
  await quiet(page)
  await forget(page)

  for (let i = 0; i < 2; i++) {
    const asked = count(sent, 'stats.dashboard.overview')
    await change({})
    await expect.poll(() => count(sent, 'stats.dashboard.overview')).toBeGreaterThan(asked)
    await quiet(page)
  }
  expect(await played(page)).toEqual([])

  await change({ sessions: 12 })
  await expect.poll(async () => (await played(page)).length).toBeGreaterThan(0)
  await quiet(page)
  await forget(page)
  await change({ sessions: 12 })
  await quiet(page)
  expect(await played(page)).toEqual([])
})

test('a finding’s title keeps its width on the way to the panel and back', async ({ page }) => {
  await start(page, MANAGE, { findings: [fuse] })
  // The copies that fly (health/overview/Inspector.tsx): each is put above the page with a width of its own.
  await page.evaluate(() => {
    const widths: number[] = []
    Object.assign(window, { widths })
    new MutationObserver(all => {
      for (const change of all) for (const node of change.addedNodes) if (node instanceof HTMLElement && node.inert && node.style.position === 'fixed') widths.push(Number.parseFloat(node.style.width))
    }).observe(document.body, { childList: true })
  })
  await page.locator('[data-finding-title]').first().click()
  await expect(page.getByTestId('health-inspector')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('health-inspector')).toHaveCount(0)
  // Out and back (the dev server mounts twice, so there may be one more). Without a width the words stood one under another.
  await expect.poll(() => page.evaluate(() => (window as unknown as { widths: number[] }).widths.length)).toBeGreaterThan(1)
  for (const width of await page.evaluate(() => (window as unknown as { widths: number[] }).widths)) expect(width).toBeGreaterThan(100)
})

test('offline and hidden nothing loops; the way back is lit once', async ({ page }) => {
  await record(page)
  const { state, stop, change } = await start(page, ADMIN)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/All is well/)
  await quiet(page)
  const sweeps = async () => (await played(page)).filter(p => p.on === 'gate-sweep').length
  const loops = () =>
    page.evaluate(() => document.getAnimations().filter(a => a.playState === 'running' && a.effect?.getTiming().iterations === Infinity).length)
  const hide = (hidden: boolean) =>
    page.evaluate(h => {
      Object.defineProperty(document, 'hidden', { value: h, configurable: true })
      document.dispatchEvent(new Event('visibilitychange'))
    }, hidden)
  const still = () => page.evaluate(() => document.documentElement.hasAttribute('data-still'))

  expect(await sweeps()).toBe(0)
  expect(await loops()).toBeGreaterThan(0)
  await hide(true)
  expect(await still()).toBe(true)
  expect(await loops()).toBe(0)
  await hide(false)
  expect(await loops()).toBeGreaterThan(0)

  stop()
  await expect.poll(still).toBe(true)
  expect(await loops()).toBe(0)
  state.down = false
  await expect.poll(sweeps, { timeout: 30_000 }).toBe(1)
  await expect.poll(still).toBe(false)
  await change({})
  await quiet(page)
  expect(await sweeps()).toBe(1)
})

test('a page comes from the side its tab lies on', async ({ page }) => {
  await record(page)
  await start(page, ADMIN, { drilldown: true })
  const tabs = page.getByRole('navigation', { name: 'Sections' })
  const from = async () => [...new Set((await played(page)).map(p => /"translate":"(-?14px 0)"/.exec(p.name)?.[1]).filter(Boolean))]
  for (const [name, side] of [['Database', '14px 0'], ['Runtime', '-14px 0']] as const) {
    await quiet(page)
    await forget(page)
    await tabs.getByRole('link', { name }).click()
    await expect(tabs.getByRole('link', { name })).toHaveAttribute('aria-current', 'page')
    await expect.poll(from).toEqual([side])
  }
})

test('the sidebar folds around its icons', async ({ page }) => {
  await scriptWs(page, () => false, () => undefined, { superAdmin: true })
  await page.goto('/shares')
  const icons = () => page.getByRole('navigation', { name: 'Main' }).locator('a > svg').evaluateAll(all => all.map(el => Math.round(el.getBoundingClientRect().x)))
  await expect(page.getByTestId('nav-marker')).toBeVisible()
  await expect.poll(async () => new Set(await icons()).size).toBe(1)
  const before = await icons()
  await page.getByRole('button', { name: 'Collapse sidebar' }).click()
  await expect(page.getByRole('button', { name: 'Expand sidebar' })).toBeVisible()
  expect(await icons()).toEqual(before)
  await expect.poll(() => page.locator('aside').first().evaluate(el => el.getBoundingClientRect().width)).toBe(68)
  expect(await icons()).toEqual(before)
  await expect(page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Settings' })).toBeVisible()
})

const entry = (id: number, name: string, over: object = {}) => ({ id, name, path: `/${name}`, type: 'file', size_bytes: 10, mime_type: 'text/plain', created_at: new Date((NOW - 900) * 1000).toISOString(), updated_at: new Date((NOW - 900) * 1000).toISOString(), ...over })

test('a new file is lit once, a folder comes from its side, and the toolbar stays', async ({ page }) => {
  await record(page)
  const folders: Record<string, object[]> = { '/': [entry(1, 'Trips', { type: 'directory', file_count: 1 }), entry(2, 'Notes.txt')], '/Trips': [entry(3, 'Map.txt', { path: '/Trips/Map.txt' })] }
  const sent = await scriptWs(page, c => /^(storage\.vault\.list|fs\.dir\.list)$/.test(c), frame =>
    frame.command === 'fs.dir.list' ? { data: { vault: 'Family', path: frame.payload?.path, entry: null, files: folders[String(frame.payload?.path)] } } : { data: { vaults: [{ id: 2, name: 'Family', type: 'local', owner_id: 7, quota: 0, is_active: true }] } }, { superAdmin: true })
  await page.goto('/files/2')
  await expect(page.getByRole('option')).toHaveCount(2)
  const lit = async () => (await played(page)).filter(p => p.name === 'arrived').map(p => p.on)
  const refresh = async () => {
    const asked = count(sent, 'fs.dir.list')
    await page.getByRole('button', { name: 'Refresh' }).click()
    await expect.poll(() => count(sent, 'fs.dir.list')).toBeGreaterThan(asked)
  }
  await refresh()
  await quiet(page)
  expect(await lit()).toEqual([])
  folders['/'] = [...folders['/'], entry(4, 'Tide.txt')]
  await refresh()
  await expect(page.getByRole('option')).toHaveCount(3)
  await quiet(page)
  await refresh()
  await quiet(page)
  expect(await lit()).toEqual([expect.stringContaining('Tide.txt')])

  await forget(page)
  await page.getByRole('button', { name: 'Trips' }).click()
  await expect(page.getByRole('option')).toHaveCount(1)
  const moved = async () => (await played(page)).filter(p => p.name.includes('translate'))
  await expect.poll(async () => (await moved()).map(p => p.name)).toEqual([expect.stringContaining('"18px 0"')])
  await quiet(page)
  await forget(page)
  await page.goBack()
  await expect(page.getByRole('option')).toHaveCount(3)
  await expect.poll(async () => (await moved()).map(p => p.name)).toEqual([expect.stringContaining('"-18px 0"')])
  expect((await moved())[0].on).not.toContain('Upload')
})
