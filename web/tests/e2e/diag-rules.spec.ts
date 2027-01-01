import { expect, test } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { ADMIN, VIEW, shoot, start, syncFailing } from './helpers/healthServer'
import { OFFLINE } from './helpers/scriptedWs'
import { EVENT, FIXED, REGION, TRIED, TRYING } from './fixtures/fixes'

// What the server did about a finding by itself, and what it offers (capability diag.fixes). Offline, with no daemon:
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/diag-rules.spec.ts

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const PATH = `/health?finding=${syncFailing.class}`

test('what was tried is told, and what is offered is applied with one click', async ({ page }) => {
  const asked: unknown[] = []
  const findings = [{ ...syncFailing, fixes: [TRIED, REGION] as object[] }]
  await start(page, ADMIN, {
    findings,
    changes: [EVENT],
    also: { 'diag.fix.apply': {} },   // scripted here, and answered below
    answer: (command, payload) => {
      if (command !== 'diag.fix.apply') return
      asked.push(payload)
      findings[0].fixes = [TRIED, TRYING]
      return { data: { fix: TRYING } }
    },
  }, PATH)
  const block = page.getByTestId('finding-fixes')
  await expect(block.locator('[data-rule="outage_cleared"]')).toHaveText(
    /^Tried at .+ to sync at once, as the provider answered again\. It did not help\. The next sync stopped for another reason: The bucket refused access\.$/,
  )
  await expect(page.getByTestId('inspector-around')).toContainText('Fixed by itself: the provider answered again, so the sync ran at once.')
  await shoot(page, 'fixes-offered')
  await block.getByRole('button', { name: 'Use region eu-west-1 for this bucket' }).click()
  await expect(block.locator('[data-rule="use_region"]')).toHaveText(/^Trying since .+ to use the region eu-west-1\.$/)
  expect(asked).toEqual([{ rule: 'use_region', vault_id: 4, remote_id: 9 }])
  await expect(block.getByRole('button')).toHaveCount(0)
})

test('an account that may not apply it reads the offer and has no button', async ({ page }) => {
  await start(page, VIEW, { findings: [{ ...syncFailing, fixes: [{ ...REGION, can_apply: false }] }] }, PATH)
  const block = page.getByTestId('finding-fixes')
  await expect(block).toContainText('AWS says the bucket is in eu-west-1.')
  await expect(block).toContainText('This account can’t do that.')
  await expect(block.getByRole('button')).toHaveCount(0)
})

test('a finding that is over says what fixed it, and an older server has no such block', async ({ page }) => {
  await start(page, ADMIN, {
    answer: command =>
      command === 'health.findings.list'
        ? { data: { health: { overall_status: 'info', error_count: 0, warning_count: 0, unattended_error_count: 0, unattended_warning_count: 0, checked_at: FIXED.at, findings: [], silences: [], can_manage: true, catalog: [], fixed_recently: [FIXED] } } }
        : undefined,
  }, PATH)
  await expect(page.getByTestId('finding-fixes')).toHaveText(/What this server did.*Fixed by itself at .+: the provider answered again, so the sync ran at once\.$/)

  const older = await page.context().newPage()
  await start(older, ADMIN, { findings: [syncFailing] }, PATH)
  await expect(older.getByTestId('health-inspector')).toContainText('Photos hasn’t reached its bucket')
  await expect(older.getByTestId('finding-fixes')).toHaveCount(0)
})
