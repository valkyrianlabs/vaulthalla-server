import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { changeServer } from './helpers/changeServer'
import { OFFLINE, scriptWs } from './helpers/scriptedWs'

// Settings → "Change something step by step" (/settings/change): one question per screen, the answers as a sentence on
// top, a review before anything is saved, and Undo. settings.change.* is scripted, so nothing on a real server changes.
// Offline, with no daemon:
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/settings-change.spec.ts

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const AT = '/settings/change'
const script = async (page: Page, { superAdmin = true, ...over }: Parameters<typeof changeServer>[0] & { superAdmin?: boolean } = {}) => {
  const server = changeServer(over)
  const sent = await scriptWs(page, c => c.startsWith('settings.change.') || c === 'meta.hello', server.answer, { superAdmin })
  return { ...server, sent }
}
const ask = (page: Page, name: string) => page.getByRole('heading', { level: 2, name })
const option = (page: Page, name: string | RegExp) => page.getByTestId('settings-change').getByRole('button', { name })
const back = (page: Page) => page.getByTestId('settings-change').getByRole('button', { name: 'Back', exact: true })
const sentence = (page: Page) => page.getByRole('heading', { level: 1 })

test('the Settings page leads there, and back to all settings', async ({ page }) => {
  await script(page)
  await page.goto('/settings')
  await expect(page.getByRole('link', { name: 'Open the setup guide' })).toHaveCount(0)
  await page.getByRole('link', { name: 'Change something step by step' }).click()
  await expect(ask(page, 'What would you like to change?')).toBeVisible()
  await expect(sentence(page)).toHaveText('I’d like to change …')
  await page.getByRole('link', { name: 'All settings' }).click()
  await expect(page).toHaveURL(/\/settings$/)
})

test('with the mouse: every question, the review, saved, undone', async ({ page }) => {
  const { saves, vaults } = await script(page)
  await page.goto(AT)
  await option(page, /^Deleted files and vaults/).click()
  await expect(ask(page, 'Which part?')).toBeVisible()
  await option(page, /^Deleted files One day/).click()
  await expect(ask(page, 'For which vaults?')).toBeVisible()
  await expect(option(page, /^All vaults/)).toContainText('Except the one that has its own.')
  await option(page, /^Documents/).click()
  await expect(ask(page, 'How long should “Documents” keep deleted files?')).toBeVisible()
  await expect(option(page, /^Like the whole server/)).toContainText('Set now')
  await option(page, /^One week/).click()
  await expect(sentence(page)).toHaveText('I’d like to change deleted files and vaults › how long files are kept › “Documents” › one week.')
  await expect(page.getByText('Now: Like the whole server: One day')).toBeVisible()
  expect(saves).toHaveLength(0)
  await option(page, 'Save').click()
  await expect(page.getByText('Saved.')).toBeVisible()
  expect(saves[0]).toMatchObject({ part: 'trash', vault_id: 4, choice: 'week' })
  expect(vaults[0].parts[0].answer).toBe('One week')
  // The browser's Back is back at the question, not at "Saved."
  await page.goBack()
  await expect(option(page, /^One week/)).toContainText('Set now')
  await page.goForward()
  await option(page, /^Undo/).click()
  await expect(page.getByText('Undone.')).toBeVisible()
  expect(vaults[0].parts[0].answer).toBe('Like the whole server: One day')
  await expect(option(page, /^Undo/)).toHaveCount(0)
  await option(page, 'Change something else').click()
  await expect(ask(page, 'What would you like to change?')).toBeVisible()
})

test('with the keyboard: a word, numbers, arrows, Enter and Escape', async ({ page }) => {
  const { saves } = await script(page)
  await page.goto(AT)
  const input = page.getByLabel('Type what you’re looking for')
  await expect(input).toBeFocused()
  await page.keyboard.type('logout')
  await expect(option(page, /^Sign out when idle/)).toBeVisible()
  await page.keyboard.press('Enter')
  await expect(option(page, /Set now/)).toContainText('30 minutes')
  await expect(sentence(page)).toHaveText('I’d like to change when people are signed out › …')
  await page.keyboard.press('Escape')
  await expect(ask(page, 'What would you like to change?')).toBeVisible()

  await page.keyboard.press('2')
  await expect(ask(page, 'Which part?')).toBeVisible()
  await page.keyboard.press('ArrowDown')
  await page.keyboard.press('ArrowDown')
  await page.keyboard.press('ArrowDown')
  await expect(option(page, /^Sign out when idle/)).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(option(page, /^2 hours/)).toBeVisible()
  await option(page, /^2 hours/).press('Enter')
  await expect(option(page, 'Save')).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByText('Saved.')).toBeVisible()
  expect(saves).toHaveLength(1)
  await page.keyboard.press('2')
  await expect(page.getByText('Undone.')).toBeVisible()
})

test('a number belongs to the word being typed', async ({ page }) => {
  await script(page)
  await page.goto(AT)
  await page.getByLabel('Type what you’re looking for').fill('r')
  await page.keyboard.type('2')
  await expect(page.getByLabel('Type what you’re looking for')).toHaveValue('r2')
  await expect(option(page, /^Where its files are/)).toBeVisible()
  await page.keyboard.press('Escape')
  await page.getByLabel('Type what you’re looking for').fill('xyzzy')
  await expect(page.getByText('Nothing goes by that name.')).toBeVisible()
  await expect(option(page, /^Links and gifts/)).toBeVisible()
})

test('each part of the sentence leads back, and so does the browser', async ({ page }) => {
  await script(page)
  await page.goto(`${AT}?topic=deleted&part=trash&vault=7&choice=day`)
  await expect(ask(page, 'Is this right?')).toBeVisible()
  await sentence(page).getByRole('button', { name: '“Photos”' }).click()
  await expect(ask(page, 'For which vaults?')).toBeVisible()
  await sentence(page).getByRole('button', { name: 'deleted files and vaults' }).click()
  await expect(ask(page, 'What would you like to change?')).toBeVisible()
  await page.goBack()
  await expect(ask(page, 'For which vaults?')).toBeVisible()
  await page.goBack()
  await expect(ask(page, 'Is this right?')).toBeVisible()
  await option(page, 'Choose something else').click()
  await expect(ask(page, 'How long should “Photos” keep deleted files?')).toBeVisible()
})

test('Back is there from the second question on', async ({ page }) => {
  await script(page)
  await page.goto(`${AT}?topic=deleted&part=trash&vault=7&choice=day`)
  for (const question of ['Is this right?', 'How long should “Photos” keep deleted files?', 'For which vaults?', 'Which part?']) {
    await expect(ask(page, question)).toBeVisible()
    await back(page).click()
  }
  await expect(ask(page, 'What would you like to change?')).toBeVisible()
  await expect(back(page)).toHaveCount(0)
  await expect(page.getByText('Pick with a number')).toBeVisible()
})

test('what goes for good is read before it is saved, and can’t be undone', async ({ page }) => {
  const { sent, saves } = await script(page)
  await page.goto(`${AT}?part=trash&vault=all&choice=hours_2`)
  await expect(page.getByRole('note')).toContainText('3 files (12 MB) have been in it for longer')
  await expect(page.getByText('“Photos” has a time of its own and keeps it.')).toBeVisible()
  await option(page, 'Save').click()
  await expect(page.getByText('Saved.')).toBeVisible()
  // The review was the question: it isn't asked twice.
  await expect(page.getByRole('alertdialog')).toHaveCount(0)
  expect(sent.filter(f => f.command === 'settings.change.save')).toHaveLength(1)
  expect(saves[0].confirm).toBe(true)
  await expect(option(page, /^Undo/)).toHaveCount(0)
})

test('an amount, and an answer that is set already', async ({ page }) => {
  const { saves } = await script(page)
  await page.goto(`${AT}?part=cost_warning`)
  await option(page, /^Yes/).click()
  const amount = page.getByLabel('Dollars a month')
  await amount.fill('0')
  await expect(option(page, 'Continue')).toBeDisabled()
  await amount.fill('25')
  await page.keyboard.press('Enter')
  await expect(page.getByText('Then: Above 25 dollars a month')).toBeVisible()
  await option(page, 'Save').click()
  await expect(page.getByText('Saved.')).toBeVisible()
  expect(saves[0]).toMatchObject({ part: 'cost_warning', choice: 'on', value: '25' })

  await page.goto(`${AT}?part=idle&choice=minutes_30`)
  await expect(ask(page, 'That is set already.')).toBeVisible()
  await expect(option(page, 'Save')).toHaveCount(0)
})

test('the last choice is the whole guide, and one vault’s bucket is its own page', async ({ page }) => {
  await script(page)
  await page.goto(AT)
  await option(page, /^Go through the whole guide again/).click()
  await expect(page).toHaveURL(/\/setup\?at=trash$/)
  await page.goto(AT)
  await option(page, /^Just one vault/).click()
  await option(page, /^Documents/).click()
  await expect(option(page, /^Who wins in a conflict/)).toHaveCount(0)
  await option(page, /^Where its files are/).click()
  await expect(option(page, /^On this server/)).toContainText('Set now')
  await option(page, /^In a bucket as well/).click()
  await expect(page).toHaveURL(/\/vaults\/4\/settings#remote-storage$/)
})

test('a phone: the same with a thumb, and nothing wider than the screen', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 360, height: 740 }, hasTouch: true, isMobile: true, ignoreHTTPSErrors: true, ...(OFFLINE ? {} : { storageState: authStatePath }) })
  const page = await context.newPage()
  const { saves } = await script(page)
  await page.goto(AT)
  await expect(ask(page, 'What would you like to change?')).toBeVisible()
  await expect(page.getByLabel('Type what you’re looking for')).not.toBeFocused()
  // Nothing about keys where there are none.
  await expect(page.getByText('Pick with a number')).toBeHidden()
  const fits = () => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)
  expect(await fits()).toBe(true)
  await option(page, /^Costs and disk space/).tap()
  await back(page).tap()
  await option(page, /^Costs and disk space/).tap()
  await option(page, /^Room for previews/).tap()
  await expect(back(page)).toBeVisible()
  await expect(page.getByText('Pick with a number')).toBeHidden()
  expect(await fits()).toBe(true)
  await page.getByTestId('settings-change').locator('[data-option]').filter({ hasNotText: 'Set now' }).first().tap()
  expect(await fits()).toBe(true)
  await option(page, 'Save').tap()
  await expect(page.getByText('Saved.')).toBeVisible()
  expect(saves).toHaveLength(1)
  await context.close()
})

test('only for super admins', async ({ page }) => {
  const { sent } = await script(page, { superAdmin: false })
  await page.goto(AT)
  await expect(page.getByText("You don't have access to this")).toBeVisible()
  expect(sent.filter(f => f.command.startsWith('settings.change.'))).toHaveLength(0)
})
