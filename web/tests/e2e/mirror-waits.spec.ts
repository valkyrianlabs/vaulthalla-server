import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { NOW, OFFLINE, count, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// A mirror goes one way, so it has no conflict policy to choose, and one that waits for somebody says what it would do to its
// bucket and goes ahead with exactly the list that was looked at (/vaults/<id>/sync; docs/vaults/sync.md). The vault and
// sync.* are scripted on the console socket; every name is made up. Screenshots land in test-results/.
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/mirror-waits.spec.ts          # no daemon

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const ID = 3
const MB = 1024 ** 2
const group = (...first: [string, number][]) => ({
  files: first.length,
  bytes: first.reduce((sum, [, bytes]) => sum + bytes, 0),
  first: first.map(([path, bytes]) => ({ path, bytes })),
})

const REVIEW = {
  vault_id: ID,
  vault_name: 'reels',
  hold: 'bucket',
  was: 'ask',
  deletes: group(['/exports/draft-3.mov', 310 * MB], ['/exports/notes.txt', 2048]),
  replaces: group(['/2026/harbour.mov', 940 * MB]),
  sends: group(),
  names_hidden: false,
  listed_at: NOW - 7200,
  plan: '3f9a02c1d4e7',
}

const vault = (hold: string | null, strategy = 'mirror') => ({
  id: ID,
  name: 'reels',
  slug: 'reels',
  type: 's3',
  description: '',
  owner_id: 7,
  is_active: true,
  quota: 0,
  created_at: NOW - 86_400 * 200,
  mount_point: 'reels',
  allow_fs_write: true,
  storage_layout: 'path_v0',
  encrypt_upstream: true,
  sync: { enabled: true, interval: 3600, strategy, conflict_policy: 'keep_local', mirror_hold: hold },
  remotes: [{ id: 1, name: 'aws', api_key_id: 3, bucket: 'reels-archive', storage_tier: null, state: 'active' }],
  api_key_id: 3,
  bucket: 'reels-archive',
})

const owns = (command: string) => /^(meta\.hello$|vault\.|storage\.|sync\.|stats\.|pricing\.|recovery\.)/.test(command)

const open = async (page: Page, world: { hold: string | null; review?: object; confirm?: Answer; strategy?: string }) => {
  const sent = await scriptWs(page, owns, (frame: Frame): Answer | undefined => {
    switch (frame.command) {
      case 'meta.hello':
        return {
          data: {
            server: { name: 'vaulthalla', version: '1.44.0' },
            protocol: { version: 3, min: 1, max: 3 },
            capabilities: ['sync.mirror.one_way'],
            commands: [],
            contract: { contract_version: 3, contract_hash: 'x', ws_hash: 'x', models_hash: 'x' },
          },
        }
      case 'storage.vault.get':
        return { data: { vault: vault(world.hold, world.strategy) } }
      case 'storage.vault.update':
        return { data: { vault: vault(world.hold, world.strategy) } }
      case 'storage.vault.list':
        return { data: { vaults: [vault(world.hold, world.strategy)] } }
      case 'sync.mirror.review':
        return world.review ? { data: world.review } : { error: 'you do not have permission to edit this vault', code: 'denied' }
      case 'sync.mirror.confirm':
        if (world.confirm) return world.confirm
        world.hold = null
        return { data: { ...REVIEW, hold: null } }
    }
    return undefined
  })
  await page.setViewportSize({ width: 1280, height: 1100 })
  await page.goto(`/vaults/${ID}/sync`)
  await expect(page.getByLabel('Strategy')).toBeVisible()
  return sent
}

const waiting = (page: Page) => page.getByRole('heading', { name: 'This mirror waits for you' })

test('a waiting mirror shows its list and goes ahead with exactly that', async ({ page }) => {
  const sent = await open(page, { hold: 'bucket', review: REVIEW })
  await expect(waiting(page)).toBeVisible()
  expect(count(sent, 'sync.mirror.review'), 'asked for, not before').toBe(0)
  await page.getByRole('button', { name: 'Show what would happen' }).click()
  const review = page.getByTestId('mirror-review')
  await expect(review).toContainText('/exports/draft-3.mov')
  await expect(review).toContainText('/2026/harbour.mov')
  await expect(review).not.toContainText('Uploaded')
  for (const [label, width] of [['desktop', 1280], ['phone', 390]] as const) {
    await page.setViewportSize({ width, height: 1400 })
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), label).toBe(true)
    await page.screenshot({ path: test.info().outputPath(`mirror-waits-${label}.png`) })
  }
  await page.getByRole('button', { name: 'Delete 2 objects, replace 1 object' }).click()
  await expect(waiting(page)).toHaveCount(0)
  expect(sent.find(f => f.command === 'sync.mirror.confirm')?.payload).toEqual({ vault_id: ID, plan: REVIEW.plan })
})

test('a list that changed meanwhile is shown again', async ({ page }) => {
  const sent = await open(page, {
    hold: 'both', review: REVIEW, confirm: { error: 'what would happen has changed', code: 'mirror_plan_changed' },
  })
  await expect(page.getByText('nothing is uploaded, and nothing is replaced or deleted on either side')).toBeVisible()
  await page.getByRole('button', { name: 'Show what would happen' }).click()
  await page.getByRole('button', { name: /^Delete 2 objects/ }).click()
  await expect(page.getByText('The list has changed. Look at it again.')).toBeVisible()
  await expect.poll(() => count(sent, 'sync.mirror.review')).toBeGreaterThan(1)
})

test('who may not change the vault is told who has to', async ({ page }) => {
  await open(page, { hold: 'bucket' })
  await page.getByRole('button', { name: 'Show what would happen' }).click()
  await expect(page.getByText('Somebody who may change this vault')).toBeVisible()
  await expect(page.getByRole('button', { name: /Mirror to the bucket|Delete/ })).toHaveCount(0)
})

test('a mirror has no conflict policy; another strategy asks for one again', async ({ page }) => {
  const sent = await open(page, { hold: null })
  await expect(waiting(page)).toHaveCount(0)
  await expect(page.getByLabel('On conflict')).toHaveCount(0)
  await page.getByLabel('Interval').selectOption('600')
  await page.getByRole('button', { name: 'Save sync settings' }).click()
  await expect.poll(() => count(sent, 'storage.vault.update')).toBe(1)
  const saved = sent.find(f => f.command === 'storage.vault.update')?.payload as { sync: object }
  expect(saved.sync).not.toHaveProperty('conflict_policy')

  await expect(page.getByRole('button', { name: 'Save sync settings' })).toBeDisabled()
  await page.getByLabel('Strategy').selectOption('sync')
  await expect(page.getByLabel('On conflict')).toHaveValue('ask')
})
