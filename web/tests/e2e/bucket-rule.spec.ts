import { expect, test, type Page } from '@playwright/test'
import { NOW, OFFLINE, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// The rule for buckets with readable names (docs/vaults/sync.md): the conflict policy and the listing under the further settings,
// what was not taken over, files that never were in the bucket, and a bucket that isn't the one the vault knew. The console socket
// is scripted and every name is made up. Offline only:
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/bucket-rule.spec.ts
// VAULTHALLA_E2E_SHOTS=<directory> saves each screen there at desktop and phone width.

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const GB = 1024 ** 3
const iso = (secondsAgo: number) => new Date((NOW - secondsAgo) * 1000).toISOString()

const shot = async (page: Page, name: string) => {
  const dir = process.env.VAULTHALLA_E2E_SHOTS
  if (!dir) return
  for (const [size, width, height] of [['desktop', 1280, 860], ['phone', 390, 844]] as const) {
    await page.setViewportSize({ width, height })
    await page.waitForTimeout(400) // the entry animation
    await page.screenshot({ path: `${dir}/${name}-${size}.png` })
  }
  await page.setViewportSize({ width: 1280, height: 860 })
}

const vault = (over: Record<string, unknown> = {}) => ({
  id: 5, name: 'Studio', slug: 'studio', fuse_name: null, effective_fuse_name: 'studio', description: 'Films and papers',
  type: 's3', owner_id: 7, owner: 'e2e-user', quota: 0, is_active: true, created_at: iso(86_400 * 90), api_key_id: 1, bucket: 'studio-aws',
  encrypt_upstream: false, storage_layout: 'transparent', storage_tier_id: null, local_limit_bytes: null,
  sync: {
    strategy: 'mirror', conflict_policy: 'auto', interval: '10m', enabled: true, s3_request_budget: {}, max_remote_index_age_seconds: null,
    list_every_seconds: null,
  },
  ...over,
})

const status = (over: Record<string, unknown> = {}) => ({
  vault_id: 5, vault_name: 'Studio', bucket: 'studio-aws', readable: true, conflict_policy: 'auto', list_every_seconds: 3600, listed_at: NOW - 900,
  stopped_at: null, never_sent: null, server_joined_at: null, conflicts: 0, not_taken: { files: 0, bytes: 0, first: [] }, names_hidden: false, ...over,
})

const FULL = { bucket: 'studio-aws', mode: 'full', upload: true, download: true, reason: null, set_at: null }
const REMOTE = {
  id: 1, name: 'aws', api_key_id: 1, bucket: 'studio-aws', storage_tier: null, state: 'active', read_rank: null, added_at: NOW - 86_400 * 90,
  active_at: NOW - 86_400 * 90, provider: 'AWS', publish: null, access: FULL, last_pass: null, fill: null, last_error: null,
}

const server = (over: { status?: Record<string, unknown>; vault?: Record<string, unknown> } = {}) => {
  const state = { status: status(over.status), vault: vault(over.vault) }
  const answer = (frame: Frame): Answer | undefined => {
    switch (frame.command) {
      case 'storage.vault.list':
        return { data: { vaults: [state.vault] } }
      case 'storage.vault.get':
        return { data: { vault: state.vault } }
      case 'sync.bucket.get':
        return { data: state.status }
      case 'sync.bucket.resend':
        state.status = status()
        return { data: state.status }
      case 'vault.remote.list':
        return { data: { vault_id: 5, vault_name: 'Studio', remotes: [REMOTE] } }
      case 'vault.remote.status':
        return {
          data: {
            vaults: [{ vault_id: 5, vault_name: 'Studio', type: 's3', remote: 'attached', access: FULL, remotes: [REMOTE], attach: null, detach: null, progress: null, items: null }],
          },
        }
      case 'storage.vault.sync.update':
      case 'storage.vault.update':
        return { data: { vault: state.vault } }
    }
    return undefined
  }
  return { answer, state }
}

const ADMIN = ['admin.vaults.self.edit', 'admin.vaults.user.edit', 'admin.keys.encryption.rotate'] // what the settings of a bucket need

const open = async (page: Page, s: ReturnType<typeof server>, role: true | string[] = true) => {
  const sent = await scriptWs(page, command => command !== 'auth.refresh', s.answer, { superAdmin: role })
  await page.goto('/vaults/5/sync')
  return sent
}

test('a bucket that agrees shows no panel, and its one setting is under the further settings', async ({ page }) => {
  await open(page, server())
  await expect(page.getByLabel('Strategy')).toHaveValue('mirror')
  await expect(page.getByTestId('bucket-status')).toHaveCount(0)
  await expect(page.getByLabel('On conflict')).toBeHidden()
  await page.getByText('Further settings').click()
  await expect(page.getByLabel('On conflict')).toHaveValue('auto')
  await expect(page.getByLabel('On conflict').getByRole('option')).toHaveCount(4)
  await expect(page.getByLabel('Look for changes in the bucket')).toBeVisible()
  await page.getByLabel('On conflict').scrollIntoViewIfNeeded()
  await shot(page, '40-conflict')
})

test('an encrypted bucket has neither the setting nor the panel', async ({ page }) => {
  await open(page, server({ vault: { encrypt_upstream: true, storage_layout: 'opaque_v1' }, status: { conflicts: 3 } }))
  await page.getByText('Further settings').click()
  await expect(page.getByLabel('Max remote index age (seconds)')).toBeVisible()
  await expect(page.getByLabel('On conflict')).toHaveCount(0)
  await expect(page.getByLabel('Look for changes in the bucket')).toHaveCount(0)
  await expect(page.getByTestId('bucket-status')).toHaveCount(0)
  await expect(page.getByTestId('server-joined')).toHaveCount(0)
})

test('a vault that another server joined says once that its changes happen here, too', async ({ page }) => {
  await open(page, server({ vault: { encrypt_upstream: true, storage_layout: 'opaque_v1' }, status: { server_joined_at: NOW - 7200 } }))
  await expect(page.getByTestId('server-joined')).toHaveText(
    'It joined 2 hours ago. What is changed or deleted there happens here as well. What it deletes goes to this server’s trash.')
  await expect(page.getByLabel('Strategy').getByRole('option')).toHaveText(['Cache', 'Mirror'])
  await shot(page, '45-server-joined')
})

test('what was not taken over is listed with its reason, and what never was in the bucket is said', async ({ page }) => {
  await open(page, server({
    status: {
      never_sent: { files: 212, bytes: 4 * GB, since: NOW - 7200 }, conflicts: 2,
      not_taken: {
        files: 4, bytes: 131 * GB,
        first: [
          { path: '/Archive/reel-01.mov', bytes: 96 * GB, reason: 'archived' },
          { path: '/Rushes/day-14.mov', bytes: 34 * GB, reason: 'no_space' },
          { path: '/exports//final.mov', bytes: 0.6 * GB, reason: 'name' },
          { path: '/exports/master.mov', bytes: 0.4 * GB, reason: 'budget' },
        ],
      },
    },
  }))
  const panel = page.getByTestId('bucket-status')
  await expect(panel).toContainText('212 files (4.00 GB) were never sent to the bucket. They are being uploaded now.')
  await expect(panel).toContainText('2 files changed here and in the bucket, and wait for you.')
  await expect(panel.getByRole('link', { name: 'Decide' })).toHaveAttribute('href', '/sync-conflicts')
  await expect(panel).toContainText('Not taken over from the bucket: 4')
  await expect(panel).toContainText('They stay in the bucket as they are.')
  await expect(panel.getByRole('listitem').filter({ hasText: 'reel-01.mov' })).toContainText('Archived. It takes a restore with the provider first.')
  await expect(panel.getByRole('listitem').filter({ hasText: 'day-14.mov' })).toContainText('No room for it on this server.')
  await expect(panel.getByRole('listitem').filter({ hasText: 'final.mov' })).toContainText('No file here can have that name.')
  await panel.scrollIntoViewIfNeeded()
  await shot(page, '41-not-taken')
})

test('a bucket that isn’t the same one: nothing was removed, and everything can be uploaded again', async ({ page }) => {
  const sent = await open(page, server({ status: { stopped_at: NOW - 600, to_send: { files: 1204, bytes: 312 * GB }, lost: { files: 0, bytes: 0, first: [] } } }))
  const panel = page.getByTestId('bucket-stopped')
  await expect(panel).toContainText('Nothing was removed on this server.')
  await expect(panel.getByRole('link', { name: 'Disconnect the bucket…' })).toHaveAttribute('href', '/vaults/5/settings')
  await expect(page.getByTestId('bucket-lost')).toHaveCount(0)
  await panel.scrollIntoViewIfNeeded()
  await shot(page, '42-another-bucket')
  await panel.getByRole('button', { name: 'Upload everything again…' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('Every file of “Studio” on this server goes to “studio-aws”: up to 1,204 files, 312 GB.')
  await shot(page, '43-upload-again')
  expect(sent.some(f => f.command === 'sync.bucket.resend')).toBe(false)
  await dialog.getByRole('button', { name: 'Upload everything' }).click()
  await expect(dialog).toHaveCount(0)
  await expect(panel).toHaveCount(0)
  expect(sent.find(f => f.command === 'sync.bucket.resend')?.payload).toEqual({ vault_id: 5, bucket: 'studio-aws' })
})

test('an emptied encrypted bucket stops too, and what only it had is named before the choice', async ({ page }) => {
  await open(page, server({
    vault: { encrypt_upstream: true, storage_layout: 'opaque_v1', sync: { ...vault().sync, strategy: 'hybrid' } },
    status: {
      readable: false, conflict_policy: null, list_every_seconds: null, stopped_at: NOW - 600, to_send: { files: 1204, bytes: 312 * GB },
      lost: { files: 3, bytes: 131 * GB, first: [
        { path: '/Archive/reel-01.mov', bytes: 96 * GB }, { path: '/Archive/reel-02.mov', bytes: 34 * GB }, { path: '/Papers/scan.pdf', bytes: GB },
      ] },
    },
  }), ADMIN)
  const panel = page.getByTestId('bucket-stopped')
  await expect(panel).toContainText('Nothing was removed on this server.')
  const lost = page.getByTestId('bucket-lost')
  await expect(lost).toContainText('Lost: 3 files (131 GB)')
  await expect(lost).toContainText('Uploading everything again doesn’t bring them back.')
  await expect(lost.getByRole('listitem')).toHaveText([/reel-01\.mov/, /reel-02\.mov/, /scan\.pdf/])
  const upload = panel.getByRole('button', { name: 'Upload everything again…' })
  expect((await lost.boundingBox())!.y).toBeLessThan((await upload.boundingBox())!.y)
  await panel.scrollIntoViewIfNeeded()
  await shot(page, '46-encrypted-bucket-emptied')
  await upload.click()
  await expect(page.getByRole('dialog')).toContainText('3 files were only in the bucket and stay lost.')
  await shot(page, '47-encrypted-upload-again')

  // The other choice fetches nothing, and says what goes with the bucket.
  await page.getByRole('button', { name: 'Cancel' }).click()
  await panel.getByRole('link', { name: 'Disconnect the bucket…' }).click()
  await page.getByTestId('remote-detach').click()
  const leaving = page.getByRole('alertdialog').or(page.getByRole('dialog'))
  await expect(leaving).toContainText('Nothing is fetched, as this isn’t the bucket the vault knew.')
  await expect(leaving).toContainText('3 file(s) that only the bucket had are lost, and leave the vault.')
  await shot(page, '48-encrypted-disconnect')
})
