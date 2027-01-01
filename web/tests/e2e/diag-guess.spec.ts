import { expect, test } from '@playwright/test'
import { explicitSkipRequested } from './helpers/auth'
import { ADMIN, VIEW, fuse, shoot, start, syncFailing } from './helpers/healthServer'
import { NOW, OFFLINE } from './helpers/scriptedWs'
import { LIKELY, QUOTED, TOO_LITTLE } from './fixtures/diagGuess'

// What is most likely behind a finding, in its details (capability diag.likely). Only against a scripted server.
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/diag-guess.spec.ts

test.skip(explicitSkipRequested() || !OFFLINE, 'a scripted server only')
test.use({ viewport: { width: 1280, height: 900 } })

const path = (cls: string) => `/health?finding=${encodeURIComponent(cls)}`

test('a finding’s details say the likely causes, what speaks for them and where to look', async ({ page }) => {
  await start(page, ADMIN, { findings: [{ ...syncFailing, likely: LIKELY }] }, path(syncFailing.class as string))
  const block = page.getByTestId('health-inspector').getByTestId('inspector-likely')
  await expect(block.getByRole('heading', { name: 'Most likely' })).toBeVisible()
  const [first, second] = [block.getByRole('listitem').nth(0), block.getByRole('listitem').nth(1)]
  await expect(first).toContainText('was changed shortly before')
  await expect(first).not.toContainText('Possible')
  await expect(first).toContainText('s3.access_denied while uploading, HTTP 403 AccessDenied')
  await expect(first.getByText(QUOTED)).toBeVisible()
  await expect(first.getByRole('link', { name: 'Look here first: Open the API keys' })).toHaveAttribute('href', '/credentials')
  await expect(second).toContainText('Possible')
  await expect(second).toContainText(`vh diag around ${NOW - 7000}`)
  await expect(second.getByRole('button', { name: 'Copy: See what happened around that time' })).toBeVisible()
  await shoot(page, '85-likely')
  await page.setViewportSize({ width: 390, height: 844 })
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0)
  await shoot(page, '86-likely-narrow')
})

test('too little is said as that, with what the account may not see', async ({ page }) => {
  await start(page, VIEW, { findings: [{ ...fuse, likely: TOO_LITTLE }] }, path(fuse.class as string))
  const block = page.getByTestId('inspector-likely')
  await expect(block).toContainText('Not enough to go on.')
  await expect(block).toContainText('your role doesn’t show them')
  await expect(block.getByRole('listitem')).toHaveCount(0)
})

test('an older server’s finding has no such block', async ({ page }) => {
  await start(page, ADMIN, { findings: [syncFailing] }, path(syncFailing.class as string))
  await expect(page.getByTestId('health-inspector')).toBeVisible()
  await expect(page.getByTestId('inspector-likely')).toHaveCount(0)
})
