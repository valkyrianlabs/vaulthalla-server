import { expect, test, type Page } from '@playwright/test'
import { armStepUp, authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { NOW, OFFLINE, count, scriptWs, type Answer, type Frame, type ScriptedRole } from './helpers/scriptedWs'

// The buckets of a vault (/vaults/<id>/settings#remote-storage; design/storage/several-buckets.md): one bucket reads as
// a vault's bucket, several as a list with what each holds, its access, its last sync; adding one (estimate and
// warnings before anything is sent, then the keys step-up), changing, pausing and removing one (the report, its
// choices, the typed name), an operation that stopped, and refusals in words. vault.remote.* and the vault itself are
// scripted on the console socket (helpers/scriptedWs.ts): the suite proves the console's own rules, no bucket is
// involved. Screenshots land in test-results/.
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/buckets.spec.ts                  # no daemon

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeEach(({ page }) => armStepUp(page))
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const ID = 4
const GB = 1_000_000_000
// As vault.remote.list answers (util/generated/wsContract.ts VaultRemoteInfo), loose enough to script.
interface FakeBucket {
  id: number
  name: string
  api_key_id: number
  bucket: string
  storage_tier: string | null
  state: string
  read_rank: number | null
  added_at: number
  active_at: number | null
  provider: string
  publish: null
  access: { mode: string; reason: string | null; set_by: string | null; set_at: number | null }
  last_pass: { status: string; started_at: number; finished_at: number | null; error: string | null } | null
  fill: object | null
  last_error: string | null
}

const FULL = { mode: 'full', reason: null, set_by: null, set_at: null }

const fill = (over: object = {}) => ({
  files: 1200,
  bytes: 80 * GB,
  pending_files: 0,
  pending_bytes: 0,
  waiting_for_restore: 0,
  waiting_bytes: 0,
  source_unavailable: 0,
  missing: 0,
  ...over,
})

const AWS: FakeBucket = {
  id: 1,
  name: 'aws',
  api_key_id: 3,
  bucket: 'family-photos-aws',
  storage_tier: 'standard_ia',
  state: 'active',
  read_rank: null,
  added_at: NOW - 86_400 * 90,
  active_at: NOW - 86_400 * 90,
  provider: 'AWS',
  publish: null,
  access: FULL,
  last_pass: { status: 'success', started_at: NOW - 640, finished_at: NOW - 600, error: null },
  fill: null,
  last_error: null,
}
const B2: FakeBucket = { ...AWS, id: 2, name: 'b2', api_key_id: 5, bucket: 'family-photos-b2', storage_tier: null, provider: 'Backblaze B2' }

const TWO: FakeBucket[] = [{ ...AWS, fill: fill() }, { ...B2, fill: fill() }]
const FILLING: FakeBucket[] = [
  { ...AWS, fill: fill() },
  {
    ...B2,
    state: 'filling',
    active_at: null,
    last_pass: { status: 'running', started_at: NOW - 40, finished_at: null, error: null },
    fill: fill({ pending_files: 700, pending_bytes: 44 * GB, waiting_for_restore: 12, waiting_bytes: 4 * GB }),
  },
]

const KEYS = [
  { api_key_id: 3, name: 'AWS home', provider: 'AWS', region: 'eu-central-1', admin_enabled: false },
  { api_key_id: 5, name: 'Backblaze', provider: 'Backblaze B2', region: 'eu-central-003', admin_enabled: true },
]

const vaultOf = (remotes: object[], over: object = {}) => ({
  id: ID,
  name: 'photos',
  slug: 'photos',
  type: remotes.length ? 's3' : 'local',
  description: 'Family photos',
  owner_id: 7,
  is_active: true,
  quota: 0,
  created_at: NOW - 86_400 * 200,
  mount_point: 'photos',
  allow_fs_write: true,
  storage_layout: 'opaque_v1',
  encrypt_upstream: true,
  sync: { enabled: true, interval: 900, strategy: 'cache', conflict_policy: 'keep_local' },
  ...(remotes.length ? { remotes, api_key_id: 3, bucket: 'family-photos-aws', storage_tier_id: 'standard_ia' } : {}),
  ...over,
})

const NO_ITEMS = { files_pending: 0, files_sent: 0, files_failed: 0, envelopes: 0, metadata_objects: 0, orphans: 0 }
const statusOf = (remotes: FakeBucket[], over: object = {}) => ({
  vault_id: ID,
  vault_name: 'photos',
  type: remotes.length ? 's3' : 'local',
  remote: remotes.length ? 'attached' : 'none',
  access: remotes.length ? FULL : null,
  remotes,
  attach: null,
  detach: null,
  progress: null,
  items: NO_ITEMS,
  ...over,
})

const REMOVAL = {
  state: 'hydrating',
  mode: 'hydrate',
  removal: { remote_id: 2, name: 'b2', fetch_first: true, archived_ok: false },
  lost: null,
  api_key_id: 5,
  bucket: 'family-photos-b2',
  started_at: NOW - 300,
  started_by: 7,
  attempts: 1,
  verified_at: null,
  cutover_at: null,
  done_at: null,
  aborted_at: null,
  abort_requested_at: null,
  estimate: null,
  items: { files_pending: 20, files_verified: 60, files_failed: 0, files_fetched: 60, envelopes: 0, envelopes_copied: 0 },
  last_error: null,
}
const PROGRESS = {
  phase: 'hydrating',
  files_total: 80,
  files_done: 60,
  bytes_total: 10 * GB,
  bytes_done: 6 * GB,
  bytes_per_second: 24_000_000,
  eta_seconds: 170,
  passes: 0,
  updated_at: NOW,
}

const none = { files: 0, bytes: 0, paths: [] }
const report = (over: object = {}, blockers: object[] = []) => ({
  vault_id: ID,
  vault_name: 'photos',
  remote_id: 2,
  remote: 'b2',
  bucket: 'family-photos-b2',
  started: false,
  blockers,
  plan: {
    files: 1200,
    bytes: 80 * GB,
    held: 1200,
    disk_only: none,
    only_copy: none,
    unreadable: 0,
    only_archived: none,
    trash: none,
    versions: 0,
    fetch_cost: null,
    currency: null,
    unpriced: null,
    ...over,
  },
})

interface World {
  remotes: FakeBucket[]
  status?: object
  vault?: object
  role?: ScriptedRole
}

// A super admin's permission bits as far as these screens ask for them.
const ADMIN = [
  'admin.vaults.admin.view',
  'admin.vaults.admin.edit',
  'admin.keys.encryption.rotate',
  'admin.keys.api.admin.view',
  'admin.keys.api.admin.create',
  'admin.upstream.view',
]

const owns = (command: string) => /^(vault\.|storage\.|upstream\.|auth\.stepup\.|stats\.|sync\.|auth\.users\.|recovery\.|pricing\.)/.test(command)

const script = (page: Page, world: World, answer: (frame: Frame) => Answer | undefined = () => undefined) => {
  const vault = () => vaultOf(world.remotes, world.vault)
  return scriptWs(
    page,
    owns,
    frame => {
      const own = answer(frame)
      if (own) return own
      switch (frame.command) {
        case 'storage.vault.get':
          return { data: { vault: vault() } }
        case 'storage.vault.list':
          return { data: { vaults: [vault()] } }
        case 'storage.apiKey.list':
          return { data: { keys: KEYS } }
        case 'vault.remote.list':
          return { data: { vault_id: ID, vault_name: 'photos', remotes: world.remotes } }
        case 'vault.remote.status':
          return { data: { vaults: [statusOf(world.remotes, world.status)] } }
        case 'upstream.bucket.list':
          return {
            data: {
              inventory: {
                buckets: [
                  { name: 'family-photos-b2', region: 'eu-central-003', is_protected: false, vault_id: null },
                  { name: 'somebody-elses', region: 'eu-central-003', is_protected: false, vault_id: 9 },
                ],
              },
            },
          }
        case 'auth.users.list':
          return { data: { users: [] } }
        case 'auth.stepup.begin':
          return {
            data: { stepup_id: 'su-1', family: frame.payload?.family ?? 'keys', target: String(frame.payload?.target ?? ''), methods: ['password'] },
          }
        case 'auth.stepup.finish':
          return { data: { family: 'keys', target: null, expires_at: NOW + 300, uses: 1 } }
      }
      return undefined
    },
    { superAdmin: world.role ?? ADMIN },
  )
}

const stepUpNeeded = (target: string): Answer => ({
  error: 'Confirm it’s you',
  code: 'step_up_required',
  errorData: { family: 'keys', methods: ['password'], target },
})

const confirmStepUp = async (page: Page, action: string) => {
  const stepUp = page.getByTestId('stepup-dialog')
  await expect(stepUp).toContainText(action)
  await stepUp.getByTestId('stepup-password').fill('scripted-password')
  await stepUp.getByTestId('stepup-submit').click()
  await expect(stepUp).toHaveCount(0)
}

// The whole panel, or the dialog over it: desktop and phone width, tall enough that the sticky header covers nothing.
const shoot = async (page: Page, name: string, target = page.locator('#remote-storage')) => {
  for (const [label, size] of [
    ['desktop', { width: 1280, height: 1800 }],
    ['phone', { width: 390, height: 2200 }],
  ] as const) {
    await page.setViewportSize(size)
    await page.waitForTimeout(250)
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), `${label}: no sideways scrolling`).toBe(true)
    await target.screenshot({ path: test.info().outputPath(`${name}-${label}.png`) })
  }
  await page.setViewportSize({ width: 1280, height: 1000 })
}

const open = async (page: Page, search = '') => {
  await page.goto(`/vaults/${ID}/settings${search}`)
  const panel = page.locator('#remote-storage')
  await expect(panel).toBeVisible()
  return panel
}

const card = (page: Page, bucket: string) => page.getByTestId('bucket-card').filter({ hasText: bucket })

test.describe('buckets of a vault', () => {
  test('one bucket reads as the vault’s bucket', async ({ page }) => {
    await script(page, { remotes: [AWS] })
    const panel = await open(page)
    await expect(panel.getByRole('heading', { name: 'Bucket', exact: true })).toBeVisible()
    const only = card(page, 'family-photos-aws')
    await expect(only).toContainText('eu-central-1')
    await expect(only.getByTestId('bucket-state')).toHaveText('Active')
    await expect(only.getByRole('button')).toHaveText(['Pause'])
    await expect(panel.getByTestId('bucket-add')).toBeVisible()
    await expect(panel.getByTestId('remote-detach')).toBeVisible()
    await expect(panel).not.toContainText(/remote/i)
    await shoot(page, 'one-bucket')
  })

  test('two buckets, one filling: real progress and what the rest waits for', async ({ page }) => {
    const sent = await script(page, { remotes: FILLING }, frame =>
      frame.command === 'storage.vault.sync' ? { data: { status: 'started' } } : undefined,
    )
    const panel = await open(page)
    await expect(panel.getByRole('heading', { name: 'Buckets', exact: true })).toBeVisible()
    await expect(page.getByTestId('bucket-card')).toHaveCount(2)
    const filling = card(page, 'family-photos-b2')
    await expect(filling.getByTestId('bucket-percent')).toHaveText('40 %')
    await expect(filling.getByTestId('bucket-files')).toHaveText('488 of 1,200')
    await expect(filling.getByTestId('bucket-filling')).toContainText('12 files')
    await expect(card(page, 'family-photos-aws').getByTestId('bucket-files')).toHaveText('All 1,200')
    // One bucket's form has no place with several, and the last-bucket detach neither.
    await expect(page.getByRole('heading', { name: 'Bucket settings' })).toHaveCount(0)
    await expect(panel.getByTestId('remote-detach')).toHaveCount(0)
    await shoot(page, 'two-buckets-filling')

    await filling.getByRole('button', { name: 'Sync now' }).click()
    await expect.poll(() => sent.find(f => f.command === 'storage.vault.sync')?.payload).toEqual({ id: ID, remote_id: 2 })
  })

  test('paused and restricted: why, and how to undo it', async ({ page }) => {
    const world: World = {
      remotes: [
        {
          ...TWO[0],
          access: { mode: 'read_only', reason: 'monthly budget reached', set_by: 'user:ada', set_at: NOW - 7200 },
        },
        { ...TWO[1], state: 'paused', fill: fill({ pending_files: 30, pending_bytes: 2 * GB }) },
      ],
    }
    const sent = await script(page, world, frame => {
      if (frame.command !== 'vault.remote.set') return undefined
      world.remotes = [world.remotes[0], { ...world.remotes[1], state: frame.payload?.paused ? 'paused' : 'filling' }]
      return { data: { remote: world.remotes[1] } }
    })
    await open(page)
    const aws = card(page, 'family-photos-aws')
    await expect(aws.getByTestId('remote-access-notice')).toContainText('Reason: monthly budget reached. Set by ada')
    await expect(aws.getByTestId('remote-access-notice')).toContainText(`vh vault remote access ${ID} --set full --remote aws`)
    const b2 = card(page, 'family-photos-b2')
    await expect(b2.getByTestId('bucket-state')).toHaveText('Paused')
    await expect(b2).toContainText('wait until you resume')
    await shoot(page, 'paused-and-restricted')

    await b2.getByRole('button', { name: 'Resume' }).click()
    await expect(b2.getByTestId('bucket-state')).toHaveText('Filling')
    expect(sent.find(f => f.command === 'vault.remote.set')?.payload).toEqual({ vault_id: ID, remote_id: 2, paused: false })
    // Pausing says what it means first.
    await b2.getByRole('button', { name: 'Pause' }).click()
    await expect(page.getByRole('alertdialog').or(page.getByRole('dialog'))).toContainText('Health shows this server as degraded')
  })

  test('adding one: the estimate and its warnings come before anything is sent', async ({ page }) => {
    const world: World = { remotes: [AWS] }
    let stepped = false
    const sent = await script(page, world, frame => {
      if (frame.command === 'auth.stepup.finish') stepped = true
      if (frame.command !== 'vault.remote.add') return undefined
      const start = frame.payload?.start === true
      if (start && !stepped) return stepUpNeeded(`vault.remote.add:${ID}`)
      if (start) world.remotes = FILLING
      return {
        data: {
          vault_id: ID,
          vault_name: 'photos',
          bucket: 'family-photos-b2',
          provider: 'Backblaze B2',
          storage_tier: null,
          started: start,
          sync_enabled: true,
          estimate: {
            files: 1200,
            bytes: 80 * GB,
            disk_files: 1000,
            disk_bytes: 60 * GB,
            fetched: [{ remote_id: 1, remote: 'aws', bucket: 'family-photos-aws', files: 188, bytes: 16 * GB, estimated_cost: '1.44' }],
            upload: { files: 1188, bytes: 76 * GB, estimated_cost: '0.01' },
            check_files: 1188,
            check_bytes: 76 * GB,
            waiting_for_restore: 12,
            waiting_bytes: 4 * GB,
            source_unavailable: 0,
            missing: 0,
            currency: 'USD',
            unpriced: null,
          },
          remote: null,
        },
      }
    })
    const panel = await open(page)
    await panel.getByTestId('bucket-add').click()
    const dialog = page.getByTestId('bucket-add-dialog')
    await expect(dialog.getByRole('button', { name: 'Check and estimate' })).toBeDisabled()
    await dialog.getByLabel('Provider credential').selectOption('5')
    // The account's buckets that no vault uses.
    await expect(dialog.getByLabel('Bucket', { exact: false }).locator('option')).toHaveText(['Choose a bucket', 'family-photos-b2 · eu-central-003'])
    await dialog.getByLabel('Bucket', { exact: false }).selectOption('family-photos-b2')
    await dialog.getByLabel('Short name').fill('aws')
    await expect(dialog).toContainText(/already has|that name/)
    await dialog.getByLabel('Short name').fill('')
    await shoot(page, 'add-form', dialog)
    await dialog.getByRole('button', { name: 'Check and estimate' }).click()
    await expect(dialog.getByTestId('bucket-estimate-total')).toHaveText(/1\.45/)
    await expect(dialog.getByTestId('bucket-estimate')).toContainText('188 files')
    await expect(dialog.getByTestId('bucket-estimate')).toContainText('vh fs restore')
    await expect(dialog.getByTestId('bucket-b2-lifecycle')).toContainText('delete 1 day after hiding')
    expect(sent.filter(f => f.command === 'vault.remote.add').map(f => f.payload?.start)).toEqual([false])
    await shoot(page, 'add-estimate', dialog)

    await dialog.getByTestId('bucket-add-start').click()
    await confirmStepUp(page, 'Add a bucket to this vault')
    await expect(dialog).toHaveCount(0)
    await expect(card(page, 'family-photos-b2').getByTestId('bucket-state')).toHaveText('Filling')
  })

  test('a refusal is words with a way out, never a code', async ({ page }) => {
    await script(page, { remotes: [AWS] }, frame =>
      frame.command === 'vault.remote.add' ? { error: 'the bucket is not empty', code: 'bucket_not_empty' }
      : frame.command === 'vault.remote.detach' ? { error: 'several remotes', code: 'several_remotes_unsupported' }
      : undefined,
    )
    // Back from adding a credential: the form opens with it.
    const panel = await open(page, '?add_bucket=1&api_key_id=3&bucket=family-photos-new')
    const dialog = page.getByTestId('bucket-add-dialog')
    await expect(dialog.getByLabel('Provider credential')).toHaveValue('3')
    await dialog.getByRole('button', { name: 'Check and estimate' }).click()
    await expect(dialog.getByTestId('bucket-refusal')).toContainText(/empty/)
    await expect(dialog).not.toContainText('bucket_not_empty')
    await shoot(page, 'add-refused', dialog)
    await dialog.getByRole('button', { name: 'Cancel' }).click()

    await panel.getByTestId('remote-detach').click()
    const confirmDialog = page.getByRole('alertdialog').or(page.getByRole('dialog'))
    await confirmDialog.getByRole('textbox').fill('photos')
    await confirmDialog.getByRole('button', { name: /Detach/ }).click()
    await expect(panel.getByTestId('bucket-refusal')).toBeVisible()
    await expect(panel).not.toContainText(/several_remotes|remotes/)
  })

  test('an older layout can’t have a second bucket: said before the form', async ({ page }) => {
    const sent = await script(page, { remotes: [AWS], vault: { storage_layout: 'path_v0' } })
    const panel = await open(page)
    await panel.getByTestId('bucket-add').click()
    await expect(page.getByTestId('bucket-add-dialog').getByTestId('bucket-refusal')).toContainText('older layout')
    expect(count(sent, 'vault.remote.add')).toBe(0)
  })

  test('changing one: tier and reading order', async ({ page }) => {
    const sent = await script(page, { remotes: TWO }, frame => (frame.command === 'vault.remote.set' ? { data: { remote: TWO[0] } } : undefined))
    await open(page)
    await card(page, 'family-photos-aws').getByRole('button', { name: 'Settings' }).click()
    const dialog = page.getByTestId('bucket-settings-dialog')
    await expect(dialog.getByRole('button', { name: 'Save' })).toBeDisabled()
    await dialog.getByLabel('Storage tier for new files').selectOption('')
    await dialog.getByLabel('Read from this bucket').selectOption('0')
    await shoot(page, 'bucket-settings', dialog)
    await dialog.getByRole('button', { name: 'Save' }).click()
    await expect(dialog).toHaveCount(0)
    expect(sent.find(f => f.command === 'vault.remote.set')?.payload).toEqual({ vault_id: ID, remote_id: 1, storage_tier: 'default', read_rank: 0 })
  })

  test('removing one: the report, the choice it needs, then the typed name', async ({ page }) => {
    const world: World = { remotes: TWO }
    let stepped = false
    const only = { files: 14, bytes: 3 * GB, paths: ['/2019/lake/IMG_0412.mov', '/2019/lake/IMG_0413.mov'] }
    const sent = await script(page, world, frame => {
      if (frame.command === 'auth.stepup.finish') stepped = true
      if (frame.command !== 'vault.remote.remove') return undefined
      const plan = { only_copy: only, fetch_cost: '0.03', currency: 'USD' }
      if (!frame.payload?.fetch_first) return { data: report(plan, [{ code: 'only_copy', message: 'use --fetch-first' }]) }
      if (!frame.payload?.confirm) return { data: report(plan) }
      if (!stepped) return stepUpNeeded(`vault.remote.remove:${ID}`)
      world.remotes = [TWO[0], { ...TWO[1], state: 'removing' }]
      world.status = { remote: 'removing:hydrating', detach: REMOVAL, progress: PROGRESS }
      return { data: { ...report(plan), started: true } }
    })
    const panel = await open(page)
    await card(page, 'family-photos-b2').getByTestId('bucket-remove').click()
    const dialog = page.getByTestId('bucket-remove-dialog')
    await expect(dialog.getByTestId('bucket-remove-only_copy')).toContainText('and 12 more')
    await expect(dialog).not.toContainText('--fetch-first')
    await expect(dialog.getByTestId('bucket-remove-confirm')).toBeDisabled()
    await shoot(page, 'remove-blocked', dialog)
    await dialog.getByTestId('bucket-remove-fetch').click()
    await expect(dialog.getByTestId('bucket-remove-only_copy')).toHaveCount(0)
    await expect(dialog.getByTestId('bucket-remove-confirm')).toBeDisabled()
    await dialog.getByRole('textbox').fill('photos')
    await shoot(page, 'remove-confirm', dialog)
    await dialog.getByTestId('bucket-remove-confirm').click()
    await confirmStepUp(page, 'Remove a bucket from this vault')
    await expect(dialog).toHaveCount(0)
    expect(sent.filter(f => f.command === 'vault.remote.remove').at(-1)?.payload).toEqual({
      vault_id: ID,
      remote_id: 2,
      fetch_first: true,
      archived_ok: false,
      confirm: 'photos',
    })
    // Followed here; nothing else is started meanwhile.
    await expect(panel.getByTestId('remote-progress')).toContainText('60 of 80')
    await expect(panel.getByTestId('bucket-add')).toHaveCount(0)
    await expect(card(page, 'family-photos-aws').getByTestId('bucket-remove')).toBeDisabled()
    await expect(card(page, 'family-photos-b2').getByRole('button')).toHaveCount(0)
    await shoot(page, 'removing')
  })

  test('a removal that stopped: why, resume it or keep the bucket', async ({ page }) => {
    const world: World = {
      remotes: TWO, // a removal that failed gives the bucket its state back
      status: {
        remote: 'removing:failed',
        detach: { ...REMOVAL, state: 'failed', last_error: 'The bucket answered 403 Forbidden for 20 files.' },
        progress: { ...PROGRESS, phase: 'failed', bytes_per_second: null, eta_seconds: null },
      },
    }
    const sent = await script(page, world, frame =>
      frame.command === 'vault.remote.remove' || frame.command === 'vault.remote.abort' ? { data: report() } : undefined,
    )
    const panel = await open(page)
    const progress = panel.getByTestId('remote-progress')
    await expect(progress.getByRole('alert')).toContainText('403 Forbidden')
    await shoot(page, 'failed-operation')
    await progress.getByRole('button', { name: 'Resume' }).click()
    await expect.poll(() => sent.find(f => f.command === 'vault.remote.remove')?.payload).toEqual({
      vault_id: ID,
      remote_id: 2,
      confirm: 'photos',
      fetch_first: true,
      archived_ok: false,
    })
    await progress.getByRole('button', { name: 'Keep the bucket…' }).click()
    const dialog = page.getByRole('alertdialog').or(page.getByRole('dialog'))
    await dialog.getByRole('textbox').fill('photos')
    await dialog.getByRole('button', { name: 'Keep the bucket' }).click()
    await expect.poll(() => sent.find(f => f.command === 'vault.remote.abort')?.payload).toEqual({ vault_id: ID, confirm: 'photos' })
  })

  test('a failed sync shows on its bucket, in settings and on the sync page', async ({ page }) => {
    await script(page, {
      remotes: [
        TWO[0],
        {
          ...TWO[1],
          last_pass: { status: 'error', started_at: NOW - 400, finished_at: NOW - 380, error: null },
          last_error: 'Backblaze B2 answered 403: the key may not write to this bucket.',
          fill: fill({ pending_files: 3, pending_bytes: GB }),
        },
      ],
    })
    await open(page)
    await expect(card(page, 'family-photos-b2').getByTestId('bucket-error')).toContainText('may not write')
    await shoot(page, 'failed-sync')
    await page.goto(`/vaults/${ID}/sync`)
    await expect(page.getByTestId('bucket-sync-list')).toContainText('may not write')
    await shoot(page, 'sync-page', page.getByTestId('bucket-sync-list'))
    await page.goto('/vaults')
    const row = page.getByRole('row').filter({ hasText: 'photos' })
    await expect(row).toContainText('family-photos-aws')
    await expect(row).toContainText('family-photos-b2')
    await expect(row).toContainText('AWS + Backblaze B2')
    await page.screenshot({ path: test.info().outputPath('vault-list-desktop.png') })
  })

  test('the sync policy and deleting the vault know about several buckets', async ({ page }) => {
    await script(page, { remotes: TWO, role: [...ADMIN, 'admin.vaults.admin.remove'] }, frame =>
      frame.command === 'storage.vault.remove.plan' ?
        {
          data: {
            plan: {
              id: ID,
              name: 'photos',
              type: 's3',
              provider: 'AWS, Backblaze B2',
              bucket: 'family-photos-aws, family-photos-b2',
              encrypted_upstream: true,
              key_exported: true,
              retention_window: '7 days',
              key_retention_window: '30 days',
              export_command: `vh vault keys export ${ID}`,
            },
          },
        }
      : undefined,
    )
    await page.goto(`/vaults/${ID}/sync`)
    // A mirror that lets a bucket win would delete what a bucket lacks: refused before it is sent.
    await page.getByLabel('Strategy').selectOption('mirror')
    await page.getByLabel('On conflict').selectOption('keep_remote')
    await expect(page.getByRole('button', { name: 'Save sync settings' })).toBeDisabled()
    await page.getByLabel('On conflict').selectOption('keep_local')
    await expect(page.getByRole('button', { name: 'Save sync settings' })).toBeEnabled()

    await open(page)
    await page.getByTestId('vault-delete-open').click()
    const dialog = page.getByTestId('vault-delete-dialog')
    await expect(dialog.getByTestId('vault-delete-several-buckets')).toContainText('The data in 2 buckets stays as it is')
    await expect(dialog.getByTestId('vault-delete-upstream')).toHaveCount(0)
    await shoot(page, 'delete-vault', dialog)
  })

  test('a dry run under cost control is for one bucket', async ({ page }) => {
    const sent = await script(page, { remotes: TWO, role: true }, frame =>
      frame.command === 'pricing.budget.preflight' ? { data: { decision: { allowed: true }, estimate: { available: true }, plan: {} } } : undefined,
    )
    await page.goto('/cost?tab=dry-run')
    await page.locator('#preflight-bucket').selectOption({ label: 'family-photos-b2 (b2)' })
    await page.getByRole('button', { name: 'Run dry run' }).click()
    await expect.poll(() => sent.find(f => f.command === 'pricing.budget.preflight')?.payload).toEqual({ vault_id: ID, remote_id: 2 })
  })

  test('adding a credential on the way comes back to the form with it', async ({ page }) => {
    await script(page, { remotes: [AWS] }, frame => (frame.command === 'storage.apiKey.add' ? { data: { api_key: { api_key_id: 5 } } } : undefined))
    const panel = await open(page)
    await panel.getByTestId('bucket-add').click()
    await page.getByTestId('bucket-add-dialog').getByRole('link', { name: 'add a credential' }).click()
    await expect(page).toHaveURL(new RegExp(`/credentials/new\\?vault=${ID}$`))
    await page.getByLabel('Name', { exact: false }).first().fill('Backblaze')
    await page.getByLabel('Provider', { exact: false }).first().selectOption('Backblaze B2')
    await page.getByLabel('Endpoint', { exact: false }).first().fill('https://s3.eu-central-003.backblazeb2.com')
    await page.getByLabel(/access key id/i).first().fill('scripted-id')
    await page.locator('input[type=password]').first().fill('scripted-secret')
    await page.getByRole('button', { name: /^Add credential/ }).click()
    await expect(page.getByTestId('bucket-add-dialog').getByLabel('Provider credential')).toHaveValue('5')
  })

  test('a local vault still gets its first bucket here', async ({ page }) => {
    const sent = await script(page, { remotes: [] }, frame => (frame.command === 'vault.remote.attach' ? { data: statusOf([]) } : undefined))
    const panel = await open(page)
    const form = panel.getByTestId('remote-attach-form')
    await form.getByLabel('Provider credential').selectOption('3')
    await form.getByLabel('Bucket', { exact: false }).fill('family-photos-aws')
    await shoot(page, 'attach-form')
    await form.getByRole('button', { name: 'Attach bucket…' }).click()
    await page.getByRole('alertdialog').or(page.getByRole('dialog')).getByRole('button', { name: 'Attach' }).click()
    await expect.poll(() => count(sent, 'vault.remote.attach')).toBe(1)
    expect(count(sent, 'vault.remote.list')).toBe(0)
  })

  test('without the right to change where a vault is kept, the panel only shows it', async ({ page }) => {
    await script(page, { remotes: TWO, role: ['admin.vaults.admin.view', 'admin.keys.api.admin.view'] })
    const panel = await open(page)
    await expect(page.getByTestId('bucket-card')).toHaveCount(2)
    await expect(panel.getByTestId('bucket-add')).toHaveCount(0)
    await expect(panel.getByRole('button', { name: /Pause|Remove|Settings/ })).toHaveCount(0)
  })
})
