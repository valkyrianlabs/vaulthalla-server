import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { OFFLINE, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// The first-time setup guide (/setup): a new server leads there once, answers are saved one by one, the place is kept,
// and an upgraded server gets one line. setup.guide.* is scripted (fixtures/setupGuide.json is what the server answers on
// a new install), so nothing on a real server changes. Offline, with no daemon:
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/setup-guide.spec.ts

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

type Choice = { id: string; title: string; unavailable: string }
type Question = { id: string; choices: Choice[]; recommended: string; current: string; preselected: string; answer: string; answered: boolean; value: string | null }
type Guide = { status: string; question: string | null; steps: { questions: Question[] }[]; answered: number; total: number }

// The server's side, as far as the page can tell.
const guideServer = (over: Partial<Guide> = {}) => {
  const guide: Guide = { ...JSON.parse(readFileSync(resolve(__dirname, 'fixtures/setupGuide.json'), 'utf8')), ...over }
  const questions = guide.steps.flatMap(s => s.questions)
  const set = (q: Question, choice: string, value?: string) => {
    q.current = q.id === 'keys' ? '' : choice
    q.preselected = choice
    q.answered = true
    if (value) q.value = value
    if (q.id !== 'keys') q.answer = q.choices.find(c => c.id === choice)!.title
    guide.answered = questions.filter(x => x.answered).length
  }
  const state = () => ({ status: guide.status, question: guide.question })
  const answer = (frame: Frame): Answer | undefined => {
    const p = frame.payload ?? {}
    switch (frame.command) {
      case 'meta.hello':
        return { data: { capabilities: ['setup.guide'], commands: [], server: {}, protocol: {} } }
      case 'setup.guide.state':
        return { data: state() }
      case 'setup.guide.get':
        return { data: { guide } }
      case 'setup.guide.update':
        if (guide.status !== 'finished') guide.status = String(p.status)
        guide.question = (p.question as string | undefined) ?? guide.question
        return { data: state() }
      case 'setup.guide.answer':
        if (p.question === 'trash' && p.choice === 'hours_2' && !p.confirm)
          return { error: 'Files will stay in the trash for 2 hours instead of 24 hours. 3 files (12 MB) have been in it for longer, and go with the next sync.',
            code: 'trash_keep_less' }
        set(questions.find(q => q.id === p.question)!, String(p.choice), p.value as string | undefined)
        if (guide.status !== 'finished') guide.status = 'started'
        guide.question = String(p.question)
        return { data: { guide } }
      case 'setup.guide.recommended':
        for (const q of questions) if (!q.answered && q.id !== 'keys') set(q, q.preselected || q.recommended)
        return { data: { guide } }
    }
    return undefined
  }
  return { guide, answer }
}

const start = async (page: Page, over: Partial<Guide> = {}, superAdmin = true, edit?: (q: Question) => void) => {
  const server = guideServer(over)
  if (edit) for (const step of server.guide.steps) step.questions.forEach(edit)
  const sent = await scriptWs(page, c => c.startsWith('setup.guide.') || c === 'meta.hello', server.answer, { superAdmin })
  return { ...server, sent, answers: () => sent.filter(f => f.command === 'setup.guide.answer').map(f => f.payload) }
}

const title = (page: Page) => page.getByTestId('setup-question').getByRole('heading')
const next = (page: Page) => page.getByRole('button', { name: 'Continue' }).click()

test('a new server leads to the guide once, and it goes on where it was left', async ({ page }) => {
  const { answers } = await start(page)
  await page.goto('/files')
  await expect(page).toHaveURL(/\/setup/)
  await expect(title(page)).toHaveText('How long should deleted files be kept?')
  await expect(page.getByRole('radio', { name: /One day/ })).toBeChecked()
  await next(page)
  await expect(title(page)).toHaveText('How long can a deleted vault be brought back?')
  await page.getByText('One week', { exact: true }).click()
  await next(page)
  expect(answers()).toEqual([expect.objectContaining({ question: 'trash', choice: 'day' }), expect.objectContaining({ question: 'deleted_vaults', choice: 'week' })])
  await expect(title(page)).toHaveText('Who needs a second step to sign in?')
  await next(page)

  await page.getByRole('button', { name: 'Finish later' }).click()
  await expect(page).toHaveURL(/\/files/)
  const notice = page.getByTestId('setup-guide-notice')
  await expect(notice).toContainText('The setup isn’t finished.')
  await notice.getByRole('link', { name: 'Go on' }).click()
  await expect(title(page)).toHaveText(/Let people sign in with Touch ID/)
})

test('back shows the answer, and going on again saves nothing twice', async ({ page }) => {
  const { answers } = await start(page)
  await page.goto('/setup')
  await next(page)
  await expect(title(page)).toHaveText('How long can a deleted vault be brought back?')
  await page.getByRole('button', { name: 'Back' }).click()
  await expect(page.getByRole('radio', { name: /One day/ })).toBeChecked()
  await next(page)
  await expect(title(page)).toHaveText('How long can a deleted vault be brought back?')
  expect(answers()).toHaveLength(1)
})

test('a shorter time in the trash says what goes, and is saved only after a yes', async ({ page }) => {
  const { answers } = await start(page)
  await page.goto('/setup?at=trash')
  await page.getByText('2 hours', { exact: true }).click()
  await next(page)
  const dialog = page.getByRole('alertdialog').or(page.getByRole('dialog'))
  await expect(dialog).toContainText('3 files (12 MB) have been in it for longer')
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(title(page)).toHaveText('How long should deleted files be kept?')
  await next(page)
  await dialog.getByRole('button', { name: 'Change' }).click()
  await expect(title(page)).toHaveText('How long can a deleted vault be brought back?')
  expect(answers().at(-1)).toEqual(expect.objectContaining({ question: 'trash', choice: 'hours_2', confirm: true }))
})

test('recommended settings fill in the rest and leave the keys open', async ({ page }) => {
  const { sent } = await start(page)
  await page.goto('/setup')
  await page.getByRole('button', { name: 'Use recommended settings' }).click()
  await expect(page.getByRole('heading', { name: 'Still open' })).toBeVisible()
  await expect(page.getByText('Your keys aren’t backed up.')).toBeVisible()
  expect(sent.filter(f => f.command === 'setup.guide.recommended')).toHaveLength(1)

  await page.getByRole('button', { name: 'Back up' }).click()
  await expect(page.getByRole('button', { name: 'Continue' })).toBeDisabled()
  await page.getByText('With a command', { exact: true }).click()
  await expect(page.getByText('vh vault keys export all')).toBeVisible()
})

test('a value the guide doesn’t offer stays when going on', async ({ page }) => {
  const { answers } = await start(page, {}, true, q => {
    if (q.id === 'previews') Object.assign(q, { current: '', preselected: '', answer: '10.7 GB', answered: true })
  })
  await page.goto('/setup?at=previews')
  await expect(page.getByText('Set now: 10.7 GB')).toBeVisible()
  await next(page)
  await expect(title(page)).toHaveText('How long should the history be kept?')
  expect(answers()).toHaveLength(0)
})

test('the cost warning asks for an amount', async ({ page }) => {
  const { answers } = await start(page)
  await page.goto('/setup?at=cost_warning')
  const amount = page.getByLabel('Dollars a month')
  await expect(page.getByRole('radio', { name: /Yes/ })).toBeChecked()
  await amount.fill('1,50')
  await expect(page.getByRole('button', { name: 'Continue' })).toBeDisabled()
  await amount.fill('25')
  await next(page)
  expect(answers()).toEqual([expect.objectContaining({ question: 'cost_warning', choice: 'on', value: '25' })])
})

test('an upgraded server gets one line, and it can be sent away', async ({ page }) => {
  const { guide } = await start(page, { status: 'offered' })
  await page.goto('/shares')
  const notice = page.getByTestId('setup-guide-notice')
  // With the next page: it never pushes down one that is there.
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Devices' }).click()
  await expect(notice).toContainText('Nothing changes unless you change it.')
  await notice.getByRole('button', { name: 'No, thanks' }).click()
  await expect(notice).toHaveCount(0)
  expect(guide.status).toBe('dismissed')
})

test('people who aren’t super admins never see it', async ({ page }) => {
  const { sent } = await start(page, {}, false)
  await page.goto('/files')
  await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible()
  await expect(page).toHaveURL(/\/files/)
  expect(sent.filter(f => f.command.startsWith('setup.guide.'))).toHaveLength(0)
})

test('fits a phone', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 })
  await start(page)
  await page.goto('/setup')
  await expect(page.getByText('0 of 14 answered')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Finish later' })).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375)
})
