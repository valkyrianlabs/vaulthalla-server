import { expect, test, type Page } from '@playwright/test'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { failures, fuse, queue, start, syncFailing } from './helpers/healthServer'

// Every page of the console on a phone (390 pixels) and on a tablet held upright (768), touched and not pointed at: nothing
// runs off the side, no name is cut off, and whatever can be pressed can be reached and is not under something else.
// One sign-in, then page after page. Each page is named with something that is only there once its answers are.

const FINDING = '/health?finding=system.fuse.error_rate_high'
const PAGES: [string, string | RegExp][] = [
  ['/files/4', 'cover.psd'],
  ['/shares', 'Concert.zip'],
  ['/gifts', 'Incomplete'],
  ['/gifts/new', 'Wrap it up'],
  ['/lockboxes', 'Opened'],
  ['/vaults', 'Storage healthy'],
  ['/vaults/new', /^Create/],
  ['/vaults/4', 'Storage healthy'],
  ['/vaults/4/access', 'Storage healthy'],
  ['/vaults/4/shares', 'Concert.zip'],
  ['/vaults/4/sync', 'Backblaze B2'],
  ['/vaults/4/gateway', 'Storage healthy'],
  ['/vaults/4/settings', 'Delete vault'],
  ['/sync', 'Summer reel, master.mov'],
  ['/sync-conflicts', '/Photos/a.txt'],
  ['/devices', 'Studio Mac Pro'],
  ['/devices/all', 'Studio Mac Pro'],
  ['/users', 'office-scanner-upstairs'],
  ['/users/new', /^Create/],
  ['/users/accounting-and-invoices-scanner-upstairs', 'Reset password…'],
  ['/groups', 'accounting-and-tax-advisers'],
  ['/roles', 'Super Admin'],
  ['/roles/new', 'Create role'],
  ['/credentials', 'Backblaze'],
  ['/credentials/new', /^(Add|Create|Save)/],
  ['/credentials/3', 'Delete credential'],
  ['/cost', 'Budget windows'],
  ['/s3-gateway', 'Since the gateway started'],
  ['/health', 'Operations are stuck'],
  ['/health/runtime', 'Readings'],
  ['/health/filesystem', 'Readings'],
  ['/health/storage', 'Readings'],
  ['/health/activity', 'Readings'],
  ['/health/database', 'Readings'],
  [FINDING, 'Finding details'],
  ['/health?trend=fuse_error_rate&range=7d', 'Lowest'],
  // What happened, and how it ended, without opening every row.
  ['/audit', 'Signed in from 192.168.1.42'],
  ['/linked-servers', 'office'],
  ['/linked-servers/mirrors', 'Mirror a vault'],
  ['/notifications', 'Save recipients'],
  ['/settings', 'How this server is set up.'],
  ['/settings/network', 'Listen address'],
  ['/settings/security', 'Security and sharing'],
  ['/settings/storage', 'Cache size limit'],
  ['/settings/connections', 'Connections'],
  ['/settings/monitoring', 'Monitoring'],
  ['/settings/advanced', 'Advanced'],
  ['/settings/change', 'Costs and disk space'],
  ['/account', 'Sign-in factors'],
  ['/managed-storage', 'Managed storage'],
]

// The answers were written on one day. They move to this one, so that "3 minutes ago" stays that.
const WRITTEN = Date.parse('2027-01-01T13:54:35Z')
const read = (file: string, revive?: (key: string, value: unknown) => unknown) => JSON.parse(readFileSync(path.join(__dirname, 'fixtures', file), 'utf8'), revive)
const answers = () => {
  const by = Date.now() - WRITTEN
  const all = read('narrow.json', (_, v) =>
    typeof v === 'string' && /^20\d\d-\d\d-\d\dT[\d:.]+Z$/.test(v) ? new Date(Date.parse(v) + by).toISOString()
    : typeof v === 'number' && v > 1.7e9 && v < 2e9 ? v + Math.round(by / 1000)
    : v,
  ) as Record<string, unknown>
  return { ...all, 'settings.change.get': { ...read('settingsChange.json'), vaults: [] }, 'settings.update': all['settings.get'] } as Record<string, unknown>
}

const CAPABILITIES = ['auth.identity_check', 'auth.step_up', 'cloud.relay', 'cloud.storage.managed_remotes', 'lockbox.v1', 'packages.v1', 'settings.change', 'share.transfers', 'sync.bucket_rule', 'sync.outside', 'sync.progress', 'vaults.hybrid', 'device.server.identity']

const signIn = async (page: Page) => {
  const also = answers()
  const { vaults } = also['storage.vault.list'] as { vaults: never[] }
  await start(page, 'all', { findings: [fuse, syncFailing, queue, failures], drilldown: true, also, capabilities: CAPABILITIES, vaults }, '/shares')
  await expect(page.getByText('Concert.zip').first()).toBeVisible()
}

// What is wrong with what is on the screen, in words.
const wrong = (page: Page) =>
  page.evaluate(() => {
    const out = new Set<string>()
    const W = innerWidth
    const say = (el: Element) => `“${(el.getAttribute('aria-label') ?? el.textContent ?? '').trim().slice(0, 50)}”`
    const shown = (el: Element) => el.checkVisibility({ opacityProperty: true, visibilityProperty: true }) && !el.closest('.sr-only') && el.getBoundingClientRect().width > 1
    const page = document.documentElement
    if (page.scrollWidth > W) out.add(`the page is ${page.scrollWidth} wide`)

    // Over the page, only what is in front counts.
    const front = [...document.querySelectorAll('[role=dialog]')].filter(shown).pop()
    const inside = front ?? document.querySelector('main')!
    const scrolls = (el: Element) => /auto|scroll/.test(getComputedStyle(el).overflowX) || /auto|scroll/.test(getComputedStyle(el).overflowY)
    for (const el of inside.querySelectorAll('*')) {
      if (el.children.length || !el.textContent?.trim() || !shown(el)) continue
      const r = el.getBoundingClientRect()
      let box = el.parentElement
      while (box && !scrolls(box)) box = box.parentElement
      if (r.right > W + 1 && (!box || box === page || box === document.body)) out.add(`${say(el)} runs off the side`)
      if (el.scrollWidth <= el.clientWidth + 1 || getComputedStyle(el).overflowX === 'visible' || !el.clientWidth || scrolls(el)) continue
      // A row of a list whose rows are all the same height, and what opens a menu, may cut a long name, but not to a letter.
      if (!el.closest('[role=option], [role=tree], [aria-haspopup], .rounded-full') || el.clientWidth < 90) out.add(`${say(el)} is cut off`)
    }

    for (const el of document.querySelectorAll<HTMLElement>(front ? '[role=dialog] :is(button, a[href], input, select, textarea)' : 'main :is(button, a[href], input, select, textarea, summary), header button')) {
      if (!shown(el) || (front && !front.contains(el))) continue
      el.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' })
      const r = el.getBoundingClientRect()
      const [x, y] = [r.left + r.width / 2, r.top + r.height / 2]
      if (x < 0 || x > W || y < 0 || y > innerHeight) {
        out.add(`${say(el)} can't be reached`)
        continue
      }
      const label = el.closest('label')
      const mine = (at: Element | null) => !at || el.contains(at) || at.contains(el) || label?.contains(at)
      if (!mine(document.elementFromPoint(x, y))) out.add(`${say(el)} is under ${say(document.elementFromPoint(x, y)!)}`)
      // All of it, not only its upper half. A script can scroll a panel that hides what is too much for it, a finger can't.
      for (let box = el.parentElement; box && box !== document.body; box = box.parentElement) {
        if (getComputedStyle(box).overflowY !== 'hidden') continue
        box.scrollTop = 0
        const edge = box.getBoundingClientRect()
        if (edge.height > 1 && el.getBoundingClientRect().bottom > edge.bottom + 2) out.add(`${say(el)} is cut off by its panel`)
      }
      if (el.matches('.press') && r.height < 39.5) out.add(`${say(el)} is only ${Math.round(r.height)} high`)
    }
    scrollTo(0, 0)
    return [...out]
  })

test.use({ hasTouch: true, contextOptions: { reducedMotion: 'reduce' } })

for (const [width, height] of [[390, 844], [768, 1024]] as const)
  test(`every page at ${width}: nothing off the side, nothing cut off, everything within reach`, async ({ page }) => {
    test.setTimeout(240_000)
    await page.setViewportSize({ width, height })
    await signIn(page)
    for (const [route, text] of PAGES) {
      await test.step(route, async () => {
        await page.goto(route)
        await expect.soft(page.locator('main, [role=dialog]').getByText(text).filter({ visible: true }).first(), route).toBeVisible()
        // What is still moving into place gets its time; what is wrong stays wrong.
        await expect.soft(async () => expect(await wrong(page)).toEqual([]), route).toPass({ timeout: 2500, intervals: [100, 400, 800] })
      })
    }
  })

test('long names of a vault and of a folder are read whole, beside or above the buttons', async ({ page }) => {
  const name = 'Wedding of Alexandra and Maximilian, raw footage and the edited reels 2026'
  const directory = 'Ceremony, second camera (before the color correction), originals'
  const also = answers()
  const { vaults } = also['storage.vault.list'] as { vaults: Record<string, unknown>[] }
  const long = { ...vaults.find(v => v.id === 6)!, name, description: 'Everything from the two cameras, the drone and the phones, before and after the edit' }
  also['storage.vault.list'] = { vaults: vaults.map(v => (v.id === 6 ? long : v)) }
  also['storage.vault.get'] = { vault: { ...(also['storage.vault.get'] as { vault: object }).vault, ...long } }
  await start(page, 'all', { also, capabilities: CAPABILITIES, vaults: (also['storage.vault.list'] as { vaults: never[] }).vaults }, '/vaults/6')
  for (const [width, height] of [[390, 844], [768, 1024]] as const) {
    await page.setViewportSize({ width, height })
    await page.goto('/vaults/6')
    const heading = page.getByRole('heading', { level: 1, name })
    await expect(heading).toBeVisible()
    expect((await heading.boundingBox())!.width, `the name at ${width}`).toBeGreaterThan(230)
    await expect(async () => expect(await wrong(page)).toEqual([])).toPass({ timeout: 2500 })
    await page.goto(`/files/6/${encodeURIComponent(directory)}`)
    await expect(page.getByRole('navigation', { name: 'Folder path' }).getByRole('button', { name: directory })).toBeVisible()
    await expect(async () => expect(await wrong(page)).toEqual([])).toPass({ timeout: 2500 })
  }
})

test('one event with a long word leaves the audit trail who did what', async ({ page }) => {
  const also = answers()
  const trail = also['audit.list'] as { events: Record<string, unknown>[] }
  const word = 'Hochzeitsfotografie'.repeat(5)
  also['audit.list'] = { ...trail, events: trail.events.map((e, i) => (i ? e : { ...e, message: `admin changed vault '${word}' (8)` })) }
  await page.setViewportSize({ width: 1280, height: 900 })
  await start(page, 'all', { also, capabilities: CAPABILITIES }, '/audit')
  await expect(page.locator('tbody tr').first()).toBeVisible()
  await page.waitForTimeout(300)
  for (const name of ['Action', 'Actor', 'Event']) await expect(page.getByRole('columnheader', { name, exact: true })).toBeVisible({ timeout: 2000 })
  await page.setViewportSize({ width: 1024, height: 768 })
  await expect(page.getByRole('columnheader', { name: 'Event', exact: true })).toBeVisible()
  await expect(async () => expect(await wrong(page)).toEqual([])).toPass({ timeout: 2500 })
})

test('what a phone can do with ticked files fits beside them', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await signIn(page)
  await page.goto('/files/4')
  await page.getByRole('option', { name: /cover.psd/ }).getByRole('checkbox').click({ force: true })
  // The bar stands where the toolbar was, on purpose.
  for (const name of ['Clear selection', 'Download', 'Rename', 'Delete']) await expect(page.getByRole('button', { name, exact: true }).filter({ visible: true }).first()).toBeInViewport({ ratio: 1 })
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(390)
})

test('an address among the recipients can be read on a phone', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await signIn(page)
  await page.goto('/notifications')
  const address = page.getByRole('cell', { name: 'security', exact: true })
  await expect(address).toBeVisible()
  expect((await address.boundingBox())!.width).toBeGreaterThan(200)
})

test('the end of a page can be scrolled out from under a message', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await signIn(page)
  await page.goto('/settings/storage')
  await page.getByLabel('Cache size limit').first().fill('12')
  await page.getByTestId('settings-save-bar').getByRole('button', { name: /^Save/ }).click()
  const message = page.locator('[data-sonner-toast]', { hasText: 'Settings saved' })
  await expect(message).toBeVisible()
  await expect(page.getByTestId('settings-save-bar')).toHaveCount(0)
  await expect.poll(() => page.evaluate(() => {
    scrollTo(0, document.documentElement.scrollHeight)
    const last = [...document.querySelectorAll('main :is(button, a, input, select)')].filter(el => el.checkVisibility()).pop()!
    return document.querySelector('[data-sonner-toast]')!.getBoundingClientRect().top - last.getBoundingClientRect().bottom
  })).toBeGreaterThan(0)
})

test('the marker stands on the page that is open when a tablet is turned', async ({ page }) => {
  await page.setViewportSize({ width: 600, height: 960 })
  await signIn(page)
  await page.goto('/vaults')
  await expect(page.getByText('Storage healthy').first()).toBeVisible()
  await page.setViewportSize({ width: 960, height: 600 })
  const here = page.locator('aside nav a[aria-current=page], nav a[aria-current=page]').filter({ visible: true }).first()
  await expect(here).toHaveText(/Vaults/)
  const marker = page.getByTestId('nav-marker').filter({ visible: true })
  // At once: whatever draws the sidebar again puts the marker right sooner or later.
  await page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))))
  expect((await marker.boundingBox())!.y).toBeCloseTo((await here.boundingBox())!.y, 0)
})
