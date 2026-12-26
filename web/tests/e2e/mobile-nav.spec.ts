import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { OFFLINE, scriptWs } from './helpers/scriptedWs'

// The navigation sheet on a phone: one tap opens it and it stays open, also the first time, when that tap still has to
// load it. It closes when a page is chosen and when the page changes under it.
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/mobile-nav.spec.ts            # no daemon

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, viewport: { width: 390, height: 844 }, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const start = async (page: Page) => {
  await scriptWs(page, () => false, () => undefined)
  await page.goto('/shares')
  const menu = page.getByRole('button', { name: 'Open navigation' })
  await expect(menu).toBeVisible()
  return { menu, sheet: page.getByRole('dialog', { name: 'Navigation' }) }
}

// Open, and still open a moment later: a sheet that closes itself again is on screen for a few frames.
const staysOpen = async (page: Page, sheet: ReturnType<Page['getByRole']>) => {
  await expect(sheet).toBeVisible()
  await page.waitForTimeout(500)
  await expect(sheet).toBeVisible({ timeout: 1 })
}

test('the first tap opens the navigation, and choosing a page closes it', async ({ page }) => {
  const { menu, sheet } = await start(page)
  await menu.click()
  await staysOpen(page, sheet)
  await page.screenshot({ path: test.info().outputPath('mobile-nav.png') })

  await sheet.getByRole('link', { name: 'Files' }).click()
  await expect(page).toHaveURL(/\/files/)
  await expect(sheet).toBeHidden()

  // Again on the new page, now that the sheet is loaded.
  await menu.click()
  await staysOpen(page, sheet)

  // Escape closes it, and the page is still the same one.
  await page.keyboard.press('Escape')
  await expect(sheet).toBeHidden()
  await expect(page).toHaveURL(/\/files/)
})

test('going back closes the open navigation', async ({ page }) => {
  const { menu, sheet } = await start(page)
  await menu.click()
  await sheet.getByRole('link', { name: 'Files' }).click()
  await expect(page).toHaveURL(/\/files/)
  await menu.click()
  await staysOpen(page, sheet)
  await page.goBack()
  await expect(page).toHaveURL(/\/shares/)
  await expect(sheet).toBeHidden()
})
