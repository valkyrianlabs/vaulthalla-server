import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { NOW, OFFLINE, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'
import path from 'node:path'

// "Changed outside Vaulthalla" on the Sync page: what somebody changed in a bucket without Vaulthalla, the versions this
// server kept, and the two answers to it, for one, some and all files. sync.outside.* is scripted on the console socket;
// every name is made up.
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/outside.spec.ts                  # no daemon

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const MB = 1024 ** 2
const GB = 1024 ** 3

const SMALL = {
  id: 3,
  vault_id: 4,
  vault_name: 'documents',
  remote_id: 5,
  remote_name: 'r2',
  provider: 'Cloudflare R2',
  bucket: 'studio-documents',
  started_at: NOW - 5400,
  last_at: NOW - 4980,
  files: 14,
  changed: 9,
  deleted: 3,
  both: 2,
  kept_files: 14,
  kept_bytes: 38.4 * MB,
  not_here: 0,
  not_fetched: 0,
  let_go: 0,
  share: 1.2,
  large: false,
  ends_at: null as number | null,
  held: false,
  limit_bytes: 25 * GB,
  can_hold: true,
  may_decide: true,
  free_bytes: null as number | null,
  trash_room_bytes: null as number | null,
}
const LARGE = {
  ...SMALL,
  id: 4,
  vault_id: 3,
  vault_name: 'reels',
  remote_id: 1,
  remote_name: 'aws',
  provider: 'AWS',
  bucket: 'reels-archive',
  started_at: NOW - 3 * 3600,
  last_at: NOW - 3 * 3600 + 20,
  files: 512,
  changed: 0,
  deleted: 512,
  both: 0,
  kept_files: 512,
  kept_bytes: 412 * GB,
  share: 61,
  large: true,
  ends_at: NOW + 21 * 3600,
  free_bytes: 1.2 * 1024 * GB,
  trash_room_bytes: 88 * GB,
}
const SQUEEZED = { ...SMALL, id: 5, vault_name: 'recipes', vault_id: 6, bucket: 'studio-recipes', files: 6, changed: 6, deleted: 0, both: 0, kept_files: 3, kept_bytes: 2.1 * MB, not_here: 1, let_go: 2, started_at: NOW - 86_400 * 3, last_at: NOW - 86_400 * 3 }

const version = (bytes: number, ago: number) => ({ bytes, modified_at: NOW - ago })
const FILES = [
  { id: 1, path: '/Budget/2026.xlsx', what: 'changed', now: 'bucket', mine: version(184_320, 86_400 * 9), theirs: version(191_488, 5400), state: 'kept', in_between: 0 },
  { id: 2, path: '/Contracts/Harbour lease.pdf', what: 'deleted', now: 'bucket', mine: version(2.4 * MB, 86_400 * 40), theirs: null, state: 'kept', in_between: 0 },
  { id: 3, path: '/Notes/Shot list.md', what: 'both', now: 'server', mine: version(8192, 5000), theirs: version(7680, 5400), state: 'kept', in_between: 0 },
  { id: 4, path: '/Notes/Crew.md', what: 'changed', now: 'bucket', mine: version(4096, 86_400 * 2), theirs: version(4600, 4990), state: 'kept', in_between: 2 },
]

const result = (files: number, more: object = {}) => ({ files, back: files, no_version: 0, failed: 0, errors: [], left: 0, ...more })

const owns = (command: string) => /^(meta\.hello$|vault\.|storage\.|sync\.|stats\.|trash\.)/.test(command)

const script = async (page: Page, events: object[], decide?: (frame: Frame) => Answer) => {
  const world = { events, often: [] as object[] }
  const sent = await scriptWs(page, owns, frame => {
    const now = Math.floor(Date.now() / 1000)
    switch (frame.command) {
      case 'meta.hello':
        return {
          data: {
            server: { name: 'vaulthalla', version: '1.44.0' },
            protocol: { version: 3, min: 1, max: 3 },
            capabilities: ['sync.progress', 'sync.outside'],
            commands: [],
            contract: { contract_version: 3, contract_hash: 'x', ws_hash: 'x', models_hash: 'x' },
          },
        }
      case 'sync.progress.subscribe':
      case 'sync.progress.get':
        return { data: { now, vaults: [{ vault_id: 4, vault_name: 'documents', whole_vault: true, names_hidden: false, remotes: [{ remote_id: 5, name: 'r2', provider: 'Cloudflare R2', storage_tier: null, bucket: 'studio-documents', state: 'active', access: 'full', running: null, last: null, next: { state: 'scheduled', due_at: NOW + 3000, after_seconds: null } }] }] } }
      case 'sync.parity.get':
        return { data: { vault_id: 4, vault_name: 'documents', whole_vault: true, names_hidden: false, remotes: [{ remote_id: 5, name: 'r2', provider: 'Cloudflare R2', storage_tier: null, bucket: 'studio-documents', state: 'active', access: 'full', all: { files: 1204, bytes: 8.4 * GB }, held: { files: 1204, bytes: 8.4 * GB }, proof: { listed: { files: 1204, bytes: 8.4 * GB }, checksum: { files: 0, bytes: 0 }, records: { files: 0, bytes: 0 } }, missing: [], listed_at: NOW - 600, last_success_at: NOW - 600, surveyed_at: NOW }] } }
      case 'sync.outside.list':
        return { data: { now, events: world.events, often: world.often } }
      case 'sync.outside.files':
        return { data: { total: FILES.length, offset: 0, files: FILES } }
      case 'sync.outside.decide':
        return decide?.(frame) ?? { data: { result: result((frame.payload?.ids as number[] | undefined)?.length ?? 14) } }
      case 'sync.outside.hold':
        return { data: { event_id: frame.payload?.event_id } }
    }
    return undefined
  })
  return { sent, world }
}

const shots = process.env.VAULTHALLA_E2E_SHOTS
const shoot = async (page: Page, name: string) => {
  for (const [label, size] of [
    ['desktop', { width: 1280, height: 1100 }],
    ['phone', { width: 390, height: 1500 }],
  ] as const) {
    await page.setViewportSize(size)
    await page.waitForTimeout(250)
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `${label}: no sideways scrolling`).toBe(true)
    await page.screenshot({ path: shots ? path.join(shots, `${name}-${label}.png`) : test.info().outputPath(`${name}-${label}.png`) })
  }
  await page.setViewportSize({ width: 1280, height: 1000 })
}

test('a small event says what happened, and is decided for all at once', async ({ page }) => {
  const { sent, world } = await script(page, [SMALL])
  await page.goto('/sync')
  const section = page.getByTestId('outside-changes')
  await expect(section).toContainText('14 files changed in this bucket, and it wasn’t us.')
  await expect(section).toContainText('9 have new content, 3 were deleted and 2 were changed here as well, and the later version won.')
  await expect(section).toContainText('We followed along and kept your versions')
  await shoot(page, '20-outside-small')
  world.events = []
  await section.getByRole('button', { name: 'Keep the changes' }).click()
  await expect(section).toHaveCount(0)
  expect(sent.find(f => f.command === 'sync.outside.decide')?.payload).toMatchObject({ event_id: 3, decision: 'keep' })
})

test('one by one: some files go back, and the bucket’s version of one is taken', async ({ page }) => {
  const { sent } = await script(page, [SMALL])
  await page.goto('/sync')
  await page.getByRole('button', { name: 'Decide one by one' }).click()
  const files = page.getByTestId('outside-files')
  await expect(files).toContainText('Yours is the later one and stayed.')
  await files.getByRole('checkbox', { name: 'Select 2026.xlsx' }).check()
  await files.getByRole('checkbox', { name: 'Select Harbour lease.pdf' }).check()
  await shoot(page, '21-outside-files')
  await files.getByRole('button', { name: 'Bring mine back' }).click()
  await expect.poll(() => sent.find(f => f.command === 'sync.outside.decide')?.payload).toMatchObject({ event_id: 3, ids: [1, 2], decision: 'mine' })
  await files.getByRole('button', { name: 'Use the bucket’s' }).click()
  await expect.poll(() => sent.filter(f => f.command === 'sync.outside.decide').at(-1)?.payload).toMatchObject({ ids: [3], decision: 'theirs' })
})

test('a large event has a deadline, no joke, and can be held', async ({ page }) => {
  const { sent } = await script(page, [LARGE, SMALL, SQUEEZED])
  await page.goto('/sync')
  const large = page.getByTestId('outside-changes').getByRole('listitem').first()
  await expect(large).toContainText('512 files were deleted in this bucket, not through Vaulthalla. That is 61% of this vault.')
  await expect(large).toContainText('Your versions are still here')
  await expect(large).toContainText(/Decide (today|tomorrow) before .* After that they are gone/)
  await expect(large).not.toContainText('tightrope')
  await shoot(page, '22-outside-large')
  await large.getByRole('button', { name: 'Keep until I decide' }).click()
  await expect.poll(() => sent.find(f => f.command === 'sync.outside.hold')?.payload).toMatchObject({ event_id: 4 })
})

test('bringing many back asks first, with what it uploads', async ({ page }) => {
  await script(page, [LARGE], frame =>
    frame.payload?.confirm ? { data: { result: result(512) } }
    : { error: '512 files go back to the bucket: 412 GB are uploaded. AWS charges about $0.27 for the requests.', code: 'outside_upload' })
  await page.goto('/sync')
  await page.getByRole('button', { name: 'Bring mine back' }).click()
  const dialog = page.getByRole('alertdialog').or(page.getByRole('dialog'))
  await expect(dialog).toContainText('412 GB are uploaded')
  await dialog.getByRole('button', { name: 'Bring mine back' }).click()
  await expect(page.getByText('512 files: your version is back')).toBeVisible()
})

test('what takes longer than one answer is asked for again, and what failed is said once', async ({ page }) => {
  let round = 0
  const { sent } = await script(page, [SMALL], () => ({
    data: { result: round++ ? result(5, { failed: 1, errors: [{ path: '/Notes/Crew.md', error: 'you may not change this file' }] }) : result(8, { left: 6 }) },
  }))
  await page.goto('/sync')
  await page.getByRole('button', { name: 'Bring mine back' }).click()
  await expect(page.getByText('13 files: your version is back')).toBeVisible()
  await expect(page.getByText('/Notes/Crew.md: you may not change this file')).toHaveCount(1)
  const asked = sent.filter(f => f.command === 'sync.outside.decide').map(f => f.payload?.confirm)
  expect(asked, 'the whole is confirmed once').toEqual([false, true])
})

test('elsewhere: a number on the Sync entry, and a banner only for what is pressing', async ({ page }) => {
  const { world } = await script(page, [LARGE, SMALL])
  await page.goto('/devices')
  await expect(page.getByTestId('nav-waiting').first()).toHaveText('2')
  const alarm = page.getByTestId('outside-alarm')
  await expect(alarm).toContainText('512 files of the vault reels were changed or deleted in the bucket, not through Vaulthalla.')
  await expect(alarm).toContainText(/gone in 2[01] hours unless you decide/)
  await shoot(page, '23-outside-alarm')
  await alarm.getByRole('button', { name: 'Hide this until something changes' }).click()
  await expect(alarm).toHaveCount(0)
  world.events = [SMALL]
  await page.reload()
  await expect(page.getByTestId('nav-waiting').first()).toHaveText('1')
  await expect(alarm).toHaveCount(0)
})

test('a bucket that others often change gets an advice, once', async ({ page }) => {
  const { world } = await script(page, [])
  world.often = [{ vault_id: 4, vault_name: 'documents', events: 4 }]
  await page.goto('/sync')
  const advice = page.getByTestId('outside-advice')
  await expect(advice).toContainText('The bucket of documents was changed without Vaulthalla 4 times in the last 30 days.')
  await expect(advice.getByRole('link', { name: 'Open its sync settings' })).toHaveAttribute('href', '/vaults/4/sync')
  await shoot(page, '24-outside-advice')
  await advice.getByRole('button', { name: 'Leave it as it is' }).click()
  await expect(advice).toHaveCount(0)
  await page.reload()
  await expect(page.getByText('documents').first()).toBeVisible()
  await expect(advice).toHaveCount(0)
})
