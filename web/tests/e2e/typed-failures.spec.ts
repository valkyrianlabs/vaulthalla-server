import { expect, test, type Page } from '@playwright/test'
import { explicitSkipRequested } from './helpers/auth'
import { ADMIN, RECENT, failures, start } from './helpers/healthServer'
import { NOW, OFFLINE } from './helpers/scriptedWs'
import { EXISTS, LOST, OLDER, RUNS, TYPED } from './fixtures/typedFailures'
import { FAILING, openVault } from './fixtures/vaultServer'

// Why something failed, as the server says it (capability diag.failures): its words, the cause and whether a retry can help, and the
// message itself under "Details". What an older server recorded reads as before. Only against a scripted server.
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/typed-failures.spec.ts

test.skip(explicitSkipRequested() || !OFFLINE, 'a scripted server only')
test.use({ viewport: { width: 1280, height: 900 } })

const shot = async (page: Page, name: string) => {
  if (process.env.VAULTHALLA_E2E_SHOTS) await page.screenshot({ path: `${process.env.VAULTHALLA_E2E_SHOTS}/${name}.png`, animations: 'disabled' })
}

test('a sync run says what happened, and what its operations failed of', async ({ page }) => {
  const also = {
    'meta.hello': { server: { name: 'vaulthalla', version: '1.46.0' }, protocol: { version: 3, min: 1, max: 3 }, capabilities: ['health.drilldown', 'diag.failures'], commands: [], contract: { contract_version: 3, contract_hash: 'x', ws_hash: 'x', models_hash: 'x' } },
    'stats.vault.sync.runs': { stats: { vault_id: 4, runs: RUNS, limit: 100, next_before: null } },
  }
  await openVault(page, { also, path: `/vaults/4/sync?run=${TYPED}` })
  const details = page.getByTestId('sync-run-details')
  const said = details.getByTestId('failure')
  await expect(said).toContainText('The bucket refused access.')
  await expect(said).toContainText('While uploading. Cause: Permission.')
  await expect(said).not.toContainText('Can be retried')
  const line = said.getByText('3 operations failed: HTTP 403, AccessDenied')
  await expect(line).toBeHidden()
  await said.getByText('Details').click()
  await expect(line).toBeVisible()
  await expect(said).toContainText('s3.access_denied, HTTP 403, AccessDenied, request 4TX9')
  await expect(details.getByTestId('sync-run-failed').getByRole('listitem')).toHaveText(['2 × uploadThe bucket refused access.', '1 × downloadThe connection to the provider was lost.'])
  await shot(page, '80-run-failure')

  // From before there were codes: the message, as it was.
  await page.goto(`/vaults/4/sync?run=${OLDER}`)
  await expect(details).toContainText('The bucket answered 503 SlowDown')
  await expect(said).toHaveCount(0)
})

test('a failed operation says what happened on the health page', async ({ page }) => {
  const details = { ...RECENT, 'stats.system.operations': { ...RECENT['stats.system.operations'], recent_operation_errors: [{ source: 'operation', id: '812', operation: 'move', status: 'error', target: '/b', path: '/a', error: 'write: connection reset', occurred_at: NOW - 60, failure: LOST }] } }
  await start(page, ADMIN, { findings: [failures], drilldown: true, details }, '/health/activity#failure-operation-812')
  const said = page.getByTestId('health-failures').getByTestId('failure')
  await expect(said).toContainText('The connection to the provider was lost.')
  await expect(said).toContainText('Cause: Network. Can be retried.')
  await expect(said.getByText('write: connection reset')).toBeHidden()
  await said.getByText('Details').click()
  await expect(said.getByText('write: connection reset')).toBeVisible()
  await shot(page, '81-operation-failure')
})

test('and beside the vault’s page', async ({ page }) => {
  const operations = FAILING['stats.vault.operations']!
  const [failed] = operations.recent_operation_errors as object[]
  await openVault(page, { stats: { ...FAILING, 'stats.vault.operations': { ...operations, recent_operation_errors: [{ ...failed, failure: EXISTS }] } }, path: '/vaults/4?check=activity' })
  const panel = page.getByTestId('vault-check-panel')
  await expect(panel.getByTestId('failure')).toContainText('Something with this name is there already.')
  await expect(panel.getByTestId('failure')).toContainText('While moving or copying. Cause: Needs a person.')
  await shot(page, '82-vault-failure')
  await page.setViewportSize({ width: 390, height: 844 })
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0)
})
