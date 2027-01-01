import { expect, test, type Page } from '@playwright/test'
import { NOW, OFFLINE, scriptWs } from './helpers/scriptedWs'

// Menus, popovers and dialogs leave with motion, and nothing waits for it: the same button opens them again at once.
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/surface-exit.spec.ts

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const user = { id: 9, name: 'hannah', email: null, is_active: true, created_at: new Date(NOW * 1000).toISOString(), admin_role: { id: 2, name: 'user', permissions: [] }, vault_roles: [] }
const group = { id: 1, name: 'Family', description: '', members: [], created_at: new Date(NOW * 1000).toISOString() }

// Exits take half a minute, so a test can look at one that is under way.
const slowly = (page: Page) =>
  page.addStyleTag({ content: '[data-leaving] { animation-duration: 30s !important; animation-fill-mode: both !important; }' })
const leaving = (page: Page) => page.locator('[data-leaving]')

const start = async (page: Page, path = '/groups') => {
  await scriptWs(page, c => c === 'groups.list' || c === 'auth.users.list', f => ({ data: f.command === 'groups.list' ? { groups: [group] } : { users: [user] } }), { superAdmin: ['admin.identities.groups.view', 'admin.identities.groups.add', 'admin.identities.users.view'] })
  await page.goto(path)
  await expect(page.getByRole('button', { name: 'New group' })).toBeVisible()
}

test('a menu fades where it was while its button already opens it again', async ({ page }) => {
  await start(page)
  await slowly(page)
  const button = page.getByRole('button', { name: /Account menu/ })
  const menu = page.getByRole('menu')
  await button.click()
  await expect(menu).toBeVisible()
  for (let i = 0; i < 3; i++) {
    await button.click()
    await expect(menu).toHaveCount(0)
    await expect(leaving(page)).toHaveCount(1)
    expect(await leaving(page).evaluate(el => getComputedStyle(el).animationName)).toBe('shrink-out')
    await button.click()
    await expect(menu).toBeVisible()
    // The exit was called off.
    await expect(leaving(page)).toHaveCount(0)
  }
  // It isn't taken for a press outside a moment later either.
  await page.waitForTimeout(300)
  await expect(menu).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(button).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(menu).toBeVisible()
  await expect(menu.getByRole('menuitem').first()).toBeFocused()
})

test('a dialog goes back into its button, closed or dropped by its page, and can be called again meanwhile', async ({ page }) => {
  await start(page)
  await slowly(page)
  const button = page.getByRole('button', { name: 'New group' })
  const dialog = page.getByRole('dialog')
  await button.click()
  await dialog.getByRole('textbox').first().fill('Friends')
  await page.keyboard.press('Escape')
  await expect(dialog).toHaveCount(0)
  await expect(leaving(page)).toHaveCount(2) // the dialog and the shade behind it
  await expect(button).toBeFocused()
  await button.click()
  await expect(dialog).toBeVisible()
  await expect(dialog.getByRole('textbox').first()).toBeFocused()
})

test('an exit ends by itself and leaves nothing behind', async ({ page }) => {
  await start(page)
  await page.getByRole('button', { name: 'New group' }).click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(leaving(page)).toHaveCount(0)
  expect(await page.evaluate(() => document.querySelectorAll('body > [inert]').length)).toBe(0)
})
