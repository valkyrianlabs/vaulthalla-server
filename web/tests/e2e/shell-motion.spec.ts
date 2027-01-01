import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { OFFLINE, scriptWs } from './helpers/scriptedWs'

// The sidebar's one marker follows the current page, and reduced motion stops what loops and moves.
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/shell-motion.spec.ts            # no daemon

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const start = async (page: Page) => {
  await scriptWs(page, () => false, () => undefined, { superAdmin: true })
  await page.goto('/shares')
  await expect(page.getByTestId('nav-marker')).toBeVisible()
}
const entry = (page: Page, name: string) => page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name, exact: true })

// How far the marker is from the entry. Less than a pixel is none: a section's label can be 16.5 px high, and the marker is
// placed by offsets, which are whole.
const off = async (page: Page, name: string) => {
  const [marker, link] = [await page.getByTestId('nav-marker').boundingBox(), await entry(page, name).boundingBox()]
  return Math.floor(Math.abs(marker!.y - link!.y) + Math.abs(marker!.height - link!.height) + Math.abs(marker!.width - link!.width))
}
// How the marker moves when the page changes: the transitions it ran.
const slides = (page: Page) =>
  page.getByTestId('nav-marker').evaluate(el => {
    const seen: string[] = []
    ;(window as unknown as { slides: string[] }).slides = seen
    el.addEventListener('transitionrun', e => seen.push(`${(e as TransitionEvent).propertyName} ${getComputedStyle(el).transitionDuration}`))
  })
const slid = (page: Page) => page.evaluate(() => (window as unknown as { slides: string[] }).slides)

test('the marker slides to the page that opens, and folding the rail moves it at once', async ({ page }) => {
  await start(page)
  expect(await off(page, 'Shares')).toBe(0)
  await slides(page)
  // The entries come in from the side when the console opens.
  await expect.poll(async () => (await entry(page, 'Settings').boundingBox())?.x).toBe(12)
  const before = await entry(page, 'Settings').boundingBox()
  await entry(page, 'Settings').click()
  await expect(page).toHaveURL(/\/settings$/)
  await expect.poll(() => off(page, 'Settings')).toBe(0)
  expect(await slid(page)).toEqual(['transform 0.22s'])
  expect(await entry(page, 'Settings').boundingBox()).toEqual(before)

  await page.getByRole('button', { name: 'Collapse sidebar' }).click()
  await expect.poll(() => off(page, 'Settings')).toBe(0)
  expect(await slid(page)).toHaveLength(1)
})

test('reduced motion: the marker is there at once and nothing loops', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await start(page)
  await entry(page, 'Settings').click()
  await expect(page).toHaveURL(/\/settings$/)
  await expect.poll(() => off(page, 'Settings')).toBe(0)
  const loops = await page.evaluate(() => {
    const names = ['animate-spin', 'animate-ping', 'animate-pulse', 'skeleton']
    const box = document.body.appendChild(document.createElement('div'))
    box.style.animation = 'spin 1s linear infinite'
    names.forEach(name => (box.appendChild(document.createElement('i')).className = name))
    const running = document.getAnimations().filter(a => a.effect!.getComputedTiming().endTime === Infinity || Number(a.effect!.getComputedTiming().endTime) > 80)
    box.remove()
    return running.length
  })
  expect(loops).toBe(0)
})
