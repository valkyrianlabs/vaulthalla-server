import { expect, test, type Page } from '@playwright/test'
import { NOW, OFFLINE, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// Hybrid vaults (docs/vaults/s3-r2-vaults.md): "Store on disk" and "Store in cloud" for what is at the top of the vault, the
// marks, an opened cloud folder, the vault's settings, and how a vault with another strategy becomes one. The console socket is
// scripted, a small model stands for the daemon, and every name is made up. Offline only:
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/hybrid.spec.ts
// VAULTHALLA_E2E_SHOTS=<directory> saves each screen there at desktop and phone width.

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const GB = 1024 ** 3
const EDITOR = ['admin.vaults.self.edit', 'admin.vaults.self.view']
const iso = (secondsAgo: number) => new Date((NOW - secondsAgo) * 1000).toISOString()
const n = (files: number, bytes: number) => ({ files, bytes })
const NONE = n(0, 0)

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

interface Item {
  name: string
  files: number
  bytes: number
  here: number // of bytes
  cloud?: boolean
  dir?: boolean
  archives?: boolean // its tier in the bucket
  agreed?: boolean
}

const sync = (strategy: string, over: Record<string, unknown> = {}) => ({
  strategy, conflict_policy: 'keep_local', interval: '10m', enabled: true, s3_request_budget: {}, max_remote_index_age_seconds: null, ...over,
})
const vault = (over: Record<string, unknown> = {}) => ({
  id: 5, name: 'Studio', slug: 'studio', fuse_name: null, effective_fuse_name: 'studio', description: 'Films and papers',
  type: 's3', owner_id: 7, owner: 'e2e-user', quota: 0, is_active: true, created_at: iso(86_400 * 90), api_key_id: 1, bucket: 'studio-aws',
  encrypt_upstream: true, storage_layout: 'opaque_v1', storage_tier_id: null, local_limit_bytes: null, sync: sync('hybrid'), ...over,
})

// Below a folder: files of its own.
const INSIDE: Record<string, { name: string; size: number; here: boolean; mime: string }[]> = {
  '/Rushes': [
    { name: 'day-01.mov', size: 38 * GB, here: false, mime: 'video/quicktime' },
    { name: 'day-02.mov', size: 41 * GB, here: true, mime: 'video/quicktime' },
    { name: 'notes.txt', size: 2100, here: false, mime: 'text/plain' },
  ],
  '/Papers': [
    { name: 'contract.pdf', size: 240_000, here: true, mime: 'application/pdf' },
    { name: 'day-00.mov', size: 12 * GB, here: false, mime: 'video/quicktime' }, // moved here out of a cloud folder
  ],
}

const items = (): Item[] => [
  { name: 'Masters', dir: true, files: 31, bytes: 620 * GB, here: 620 * GB, archives: true },
  { name: 'Music', dir: true, files: 412, bytes: 18 * GB, here: 18 * GB },
  { name: 'Papers', dir: true, files: 96, bytes: 14 * GB, here: 2 * GB },
  { name: 'Rushes', dir: true, files: 57, bytes: 480 * GB, here: 0, cloud: true },
  { name: 'Trailers', dir: true, files: 8, bytes: 9 * GB, here: 3 * GB, cloud: true },
  { name: 'cover.psd', files: 1, bytes: 1.2 * GB, here: 1.2 * GB },
]

const review = (over: Record<string, unknown> = {}) => ({
  vault_id: 5, vault_name: 'Studio', from: 'cache', refused: null,
  entries: [
    { path: '/Masters', folder: true, files: n(31, 620 * GB), on_disk: NONE, archived: n(31, 620 * GB), store: 'cloud', archives: true, fetch_cost: null },
    { path: '/Music', folder: true, files: n(412, 18 * GB), on_disk: n(412, 18 * GB), archived: NONE, store: 'disk', archives: false, fetch_cost: null },
    { path: '/Papers', folder: true, files: n(96, 14 * GB), on_disk: n(95, 2 * GB), archived: NONE, store: 'disk', archives: false, fetch_cost: '1.0800' },
  ],
  hidden: 0, settings: [{ path: '/Masters/2024', keep: true }], limit_bytes: 100 * GB, conflict_policy: 'ask', asks: true,
  archived_conditions: ['Glacier Deep Archive (aws): a restore takes 12 to 48 hours and costs about $0.0025 per GB.'],
  currency: 'USD', unpriced: null, plan: 'a1b2c3d4e5f6', ...over,
})

// What the daemon does, as far as the console sees it.
const server = (over: { status?: Record<string, unknown>; vault?: Record<string, unknown>; review?: Record<string, unknown> } = {}) => {
  const rows = items()
  const state = { newInCloud: false, refuse: null as Answer | null, convert: null as Answer | null, job: null as Record<string, unknown> | null, vault: over.vault ?? {} }
  const at = (path: unknown) => rows.find(r => `/${r.name}` === path)
  const view = (row: Item, path: string) => ({
    path, folder: Boolean(row.dir), kept: false, from: null, below: [], files: n(row.files, row.bytes), on_disk: row.here ? n(row.files, row.here) : NONE,
    remotes: [], everything_stays: null, store: row.cloud ? 'cloud' : 'disk', leaving: row.cloud && row.here ? n(3, row.here) : NONE,
    stays: [], lost: NONE, lost_files: [], archived_ok: row.agreed ? { at: iso(3600), by: 'e2e-user' } : null,
  })
  const cloudReport = (row: Item, path: string, set: boolean) => ({
    view: view(row, path), set, files: n(row.files, row.bytes), on_disk: row.here ? n(row.files, row.here) : NONE, goes: row.here ? n(row.files, row.here) : NONE,
    stays: row.here ? [{ reason: 'not_uploaded', text: '', remote: 'aws', files: 3, bytes: GB, paths: [], waits: true }] : [],
    buckets: ['studio-aws'], read_cost: ((row.bytes / GB) * 0.09).toFixed(4), currency: 'USD', archived: Boolean(row.archives),
    archived_files: NONE, archived_conditions: row.archives ? ['Glacier Deep Archive (aws): a restore takes 12 to 48 hours and costs about $0.0025 per GB.'] : [],
  })
  const diskReport = (row: Item, path: string, more: Record<string, unknown> = {}) => {
    const away = row.bytes - row.here
    return {
      view: view(row, path), set: false, to_fetch: away ? n(row.files, away) : NONE,
      sources: away ? [{ name: 'studio-aws', files: row.files, bytes: away, cost: ((away / GB) * 0.09).toFixed(4) }] : [], currency: 'USD', unpriced: null,
      free_space: 900 * GB, archived: NONE, archived_files: [], unavailable: NONE, fetched: NONE, failed: 0, failures: [], stopped: null, left: NONE, ...more,
    }
  }
  const answer = (frame: Frame): Answer | undefined => {
    const p = frame.payload ?? {}
    const path = String(p.path ?? '/')
    switch (frame.command) {
      case 'storage.vault.list':
        return { data: { vaults: [vault(state.vault)] } }
      case 'storage.vault.get':
        return { data: { vault: vault(state.vault) } }
      case 'fs.dir.list': {
        const below = INSIDE[path]
        const row = at(path)
        const placed = (r: Item) => ({ store: r.cloud ? 'cloud' : 'disk', ...(r.cloud ? { leaving: r.here > 0 } : {}) })
        return {
          data: {
            vault: 'Studio', path, entry: { id: 900, name: row?.name ?? '', path, size_bytes: 0, updated_at: iso(60), ...(row ? placed(row) : {}) },
            files: below && row ?
              below.map((f, i) => ({
                id: 100 + i, name: f.name, path: `${path}/${f.name}`, type: 'file', size_bytes: f.size, updated_at: iso(86_400 * (i + 3)), mime_type: f.mime,
                on_disk: f.here, store: row.cloud ? 'cloud' : 'disk', ...(row.cloud ? { leaving: f.here } : {}),
              }))
            : rows.map((r, i) => ({
                id: i + 1, name: r.name, path: `/${r.name}`, type: r.dir ? 'directory' : 'file', size_bytes: r.bytes, updated_at: iso(86_400 * (i + 1)),
                ...(r.dir ? { file_count: r.files, subdirectory_count: 1 } : { mime_type: 'application/octet-stream', on_disk: r.here > 0 }), ...placed(r),
              })),
          },
        }
      }
      case 'fs.store.set': {
        if (state.refuse) return state.refuse
        if (path === '/') {
          if (p.where === 'cloud' && !p.archived_ok) return { error: 'archived', code: 'archived_only', errorData: { kind: 'needs_confirmation' } }
          state.newInCloud = p.where === 'cloud'
          return { data: { cloud: null, disk: null, job: null } }
        }
        const row = at(path)!
        if (p.where === 'cloud') {
          if (p.apply) Object.assign(row, { cloud: true, agreed: p.archived_ok === true })
          return { data: { cloud: cloudReport(row, path, p.apply === true), disk: null, job: null } }
        }
        const report = diskReport(row, path)
        if (!p.apply) return { data: { cloud: null, disk: report, job: null } }
        row.cloud = false
        if (row.here === row.bytes) return { data: { cloud: null, disk: { ...report, set: true }, job: null } }
        state.job = {
          id: 41, kind: 'keep', path, folder: true, started_by: 'e2e-user', started_at: iso(0), finished_at: null, done: n(4, row.bytes * 0.3),
          total: report.to_fetch, stopping: false, error: null, keep: null, free: null,
        }
        return { data: { cloud: null, disk: { ...report, set: true }, job: state.job } }
      }
      case 'fs.local.job.get':
        if (state.job && state.job.finished_at === null) {
          const row = at(state.job.path)!
          const got = state.job.total
          row.here = row.bytes
          const running = state.job
          state.job = { ...running, done: got, finished_at: iso(0), keep: diskReport(row, String(running.path), { set: true, fetched: got }) }
          return { data: { job: running } }
        }
        return { data: { job: state.job } }
      case 'fs.metadata': {
        const [top, name] = [path.split('/')[1], path.split('/').at(-1)]
        const file = INSIDE[`/${top}`].find(f => f.name === name)!
        return {
          data: {
            path,
            entry: {
              id: 100, name, path, type: 'file', size_bytes: file.size, on_disk: file.here, store: at(`/${top}`)!.cloud ? 'cloud' : 'disk',
              remotes: [{ id: 1, name: 'studio-aws', state: 'current', verified: true, archive: 'readable' }],
            },
          },
        }
      }
      case 'fs.keep.show':
        return { data: { view: { ...view(at(path) ?? rows[0], path), stays: [{ reason: 'opened_lately', text: '', remote: null, files: 1, bytes: 41 * GB, paths: [path], waits: true }], lost: n(1, 2 * GB), lost_files: ['/Rushes/day-09.mov'] } } }
      case 'fs.local.status':
        return {
          data: {
            status: {
              cannot: { reason: 'stored_on_disk', text: '' }, files: n(605, 1142 * GB), on_disk: n(543, 644 * GB), kept: NONE, limit_bytes: null, checked: null, lost: NONE,
              hybrid: {
                new_entries: state.newInCloud ? 'cloud' : 'disk', unavailable: null, files: n(65, 489 * GB), leaving: NONE, away: n(62, 498 * GB),
                read_cost: '44.8200', currency: 'USD', last_run: null,
              },
              ...over.status,
            },
          },
        }
      case 'sync.hybrid.review':
        return { data: review(over.review) }
      case 'sync.hybrid.convert':
        if (state.convert) return state.convert
        state.vault = { sync: sync('hybrid') }
        return { data: review({ ...over.review, from: 'hybrid' }) }
    }
    return undefined
  }
  return { answer, state, rows }
}

const open = async (page: Page, s: ReturnType<typeof server>, path = '/files/5', role = EDITOR) => {
  const sent = await scriptWs(page, command => command !== 'auth.refresh', s.answer, { superAdmin: role })
  await page.goto(path)
  return sent
}
const row = (page: Page, name: string) => page.getByRole('option').filter({ hasText: name })
const choice = (page: Page, name: string) => page.getByRole('menuitemradio', { name, exact: true })
const act = async (page: Page, name: string, action: string) => {
  await row(page, name).click({ button: 'right' })
  await choice(page, action).click()
}
const applied = (sent: Frame[]) => sent.filter(f => f.command === 'fs.store.set' && f.payload?.apply).map(f => f.payload)

test('the top of the vault: a cloud for what is stored there, and two choices with a check at the one it has', async ({ page }) => {
  await open(page, server())
  await expect(row(page, 'Rushes').getByRole('img', { name: 'Stored in the cloud', exact: true })).toBeVisible()
  await expect(row(page, 'Trailers').getByRole('img', { name: /still on this server/ })).toBeVisible()
  for (const name of ['Masters', 'Music', 'Papers', 'cover.psd']) await expect(row(page, name).getByRole('img')).toHaveCount(0)
  await shot(page, '30-hybrid')
  await row(page, 'Music').click({ button: 'right' })
  await expect(page.getByRole('menuitemradio')).toHaveCount(2)
  await expect(choice(page, 'Store on disk')).toHaveAttribute('aria-checked', 'true')
  await expect(choice(page, 'Store in cloud')).toHaveAttribute('aria-checked', 'false')
  await expect(page.getByRole('menuitem', { name: /on server|server space/i })).toHaveCount(0)
  await shot(page, '31-hybrid-menu')
})

test('store in cloud: one short question with what it costs, then it is marked', async ({ page }) => {
  const sent = await open(page, server())
  await act(page, 'Music', 'Store in cloud')
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('412 files, 18.0 GB, leave this server once the bucket “studio-aws” has them. The only copy is then at the provider.')
  await expect(dialog).toContainText('Downloading all of it again costs about $1.62.')
  await expect(dialog.getByTestId('archived')).toHaveCount(0)
  await expect(dialog.getByRole('textbox')).toHaveCount(0)
  expect(applied(sent)).toEqual([])
  await shot(page, '32-cloud-standard')
  await dialog.getByRole('button', { name: 'Store in cloud' }).click()
  await expect(dialog).toHaveCount(0)
  expect(applied(sent)).toEqual([{ vault_id: 5, path: '/Music', where: 'cloud', apply: true }])
  await expect(row(page, 'Music').getByRole('img', { name: /still on this server/ })).toBeVisible()
})

test('where the bucket archives the files, the question says so, and the answer is the agreement', async ({ page }) => {
  const sent = await open(page, server())
  await act(page, 'Masters', 'Store in cloud')
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByTestId('archived')).toContainText('Opening one takes a restore first')
  await expect(dialog.getByTestId('archived')).toContainText('12 to 48 hours')
  await shot(page, '33-cloud-archive')
  await dialog.getByRole('button', { name: 'Store in cloud' }).click()
  await expect(dialog).toHaveCount(0)
  expect(applied(sent)).toEqual([{ vault_id: 5, path: '/Masters', where: 'cloud', apply: true, archived_ok: true }])
  await act(page, 'Masters', 'Store in cloud')
  await expect(dialog).toContainText('It is stored in the cloud already. e2e-user agreed')
  await expect(dialog.getByRole('button', { name: 'Store in cloud' })).toHaveCount(0)
})

test('store on disk: what it downloads and costs, then the download', async ({ page }) => {
  const sent = await open(page, server())
  await act(page, 'Rushes', 'Store on disk')
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('This server downloads 57 files, 480 GB.')
  await expect(dialog).toContainText('about $43.20')
  await shot(page, '34-disk')
  await dialog.getByRole('button', { name: 'Download 480 GB', exact: true }).click()
  await expect(dialog.getByTestId('server-space-result')).toContainText('This server downloaded 57 files')
  expect(applied(sent)).toEqual([{ vault_id: 5, path: '/Rushes', where: 'disk', apply: true }])
  await dialog.getByRole('button', { name: 'Close' }).last().click()
  await expect(row(page, 'Rushes').getByRole('img')).toHaveCount(0)
})

test('several at once: only what is at the top can be chosen, and each is set', async ({ page }) => {
  const sent = await open(page, server())
  await row(page, 'Music').click()
  await row(page, 'cover.psd').click({ modifiers: ['ControlOrMeta'] })
  await page.getByRole('button', { name: 'Store', exact: true }).click()
  await choice(page, 'Store in cloud').click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('413 files, 19.2 GB')
  await dialog.getByRole('button', { name: 'Store in cloud' }).click()
  await expect(dialog).toHaveCount(0)
  expect(applied(sent).map(p => p?.path)).toEqual(['/Music', '/cover.psd'])
})

test('an opened cloud folder says so once, and offers no choice of its own', async ({ page }) => {
  await open(page, server(), '/files/5/Rushes')
  await expect(page.getByTestId('cloud-folder')).toHaveText('Stored in the cloud. Opening a file downloads it first, and the provider may charge for that.')
  await expect(page.getByRole('listbox').getByRole('img')).toHaveCount(0)
  await shot(page, '35-cloud-folder')
  await row(page, 'day-01.mov').click({ button: 'right' })
  await expect(page.getByRole('menuitem', { name: /Preview/ })).toBeVisible()
  await expect(page.getByRole('menuitemradio')).toHaveCount(0)
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: 'Clear selection' }).click()
  await row(page, 'day-02.mov').getByRole('button', { name: 'day-02.mov' }).click()
  await expect(page.getByTestId('bucket-states')).toContainText('It is stored in the cloud and leaves this server by itself. For now it stays: Opened or downloaded lately')
})

test('what was moved out of a cloud folder keeps its cloud until it is opened', async ({ page }) => {
  await open(page, server(), '/files/5/Papers')
  await expect(page.getByTestId('cloud-folder')).toHaveCount(0)
  await expect(row(page, 'day-00.mov').getByRole('img', { name: 'In the cloud only' })).toBeVisible()
  await expect(row(page, 'contract.pdf').getByRole('img')).toHaveCount(0)
})

test('where nothing can be stored in the cloud, the server’s reason is shown', async ({ page }) => {
  const s = server()
  s.state.refuse = { error: 'nothing of this vault can be stored in the cloud only: a linked server mirrors it', code: 'cloud_unavailable' }
  await open(page, s)
  await act(page, 'Music', 'Store in cloud')
  await expect(page.getByRole('dialog')).toContainText('a linked server mirrors it')
  await expect(page.getByRole('dialog').getByRole('button', { name: 'Store in cloud' })).toBeDisabled()
})

test('without the right to change the vault the marks are there and the choices aren’t', async ({ page }) => {
  await open(page, server(), '/files/5', [])
  await expect(row(page, 'Rushes').getByRole('img', { name: 'Stored in the cloud', exact: true })).toBeVisible()
  await row(page, 'Music').click({ button: 'right' })
  await expect(page.getByRole('menuitem', { name: /Open/ })).toBeVisible()
  await expect(page.getByRole('menuitemradio')).toHaveCount(0)
})

const panel = (page: Page) => page.locator('#server-space')

test('the vault’s settings: how much is here, what is still to go, a lost file, and how new files are stored', async ({ page }) => {
  const s = server({
    status: {
      lost: n(1, 2 * GB),
      hybrid: {
        new_entries: 'disk', unavailable: null, files: n(65, 489 * GB), leaving: n(3, 3 * GB), away: n(62, 498 * GB), read_cost: '44.8200', currency: 'USD',
        last_run: { at: iso(240), freed: n(5, 6 * GB), left: NONE, stopped: null, stays: [{ reason: 'not_uploaded', text: '', files: 3, bytes: 3 * GB, waits: true }] },
      },
    },
  })
  const sent = await open(page, s, '/vaults/5/settings')
  await expect(panel(page)).toContainText('644 GB of 1.12 TB on this server')
  await expect(panel(page).getByTestId('leaving')).toContainText('3 files, 3.00 GB, stored in the cloud are still on this server and leave by themselves')
  await expect(panel(page).getByRole('alert')).toContainText('/Rushes/day-09.mov')
  await expect(panel(page).getByRole('textbox')).toHaveCount(0) // no limit: what is on disk stays
  await panel(page).scrollIntoViewIfNeeded()
  await shot(page, '36-settings')
  await panel(page).getByLabel('New files and folders at the top of the vault').selectOption('cloud')
  await page.getByRole('alertdialog').or(page.getByRole('dialog')).getByRole('button', { name: 'Store in cloud' }).click()
  await expect.poll(() => applied(sent).at(-1)).toEqual({ vault_id: 5, path: '/', where: 'cloud', apply: true, archived_ok: true })
})

test('Sync & cost of a hybrid vault: no conflict policy, and what having it all here again costs', async ({ page }) => {
  await open(page, server(), '/vaults/5/sync')
  await expect(page.getByLabel('Strategy')).toHaveValue('hybrid')
  await expect(page.getByLabel('On conflict')).toHaveCount(0)
  await expect(page.getByTestId('fetch-all')).toHaveText('62 files are in the cloud only (498 GB). Downloading all of it costs about $44.82.')
  await expect(page.getByRole('button', { name: 'Change to hybrid…' })).toHaveCount(0)
  await shot(page, '37-sync-and-cost')
})

test('a cache vault becomes hybrid: each entry with a proposal, what ends, and the agreement to archived copies', async ({ page }) => {
  const s = server({ vault: { sync: sync('cache', { conflict_policy: 'ask' }), local_limit_bytes: 100 * GB } })
  const sent = await open(page, s, '/vaults/5/sync')
  await expect(page.getByLabel('Strategy').getByRole('option', { name: 'Hybrid' })).toHaveCount(0)
  await page.getByRole('button', { name: 'Change to hybrid…' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByLabel('Where Masters is stored')).toHaveValue('cloud')
  await expect(dialog.getByLabel('Where Music is stored')).toHaveValue('disk')
  await expect(dialog).toContainText('2.00 GB of 14.0 GB on this server')
  await expect(dialog).toContainText('12.0 GB stay in the cloud until somebody opens them (about $1.08 to download)')
  await expect(dialog.getByTestId('archived')).toContainText('12 to 48 hours')
  for (const ends of ['The limit of 100 GB', '/Masters/2024']) await expect(dialog).toContainText(ends)
  await shot(page, '38-convert')
  await dialog.getByLabel('Where Papers is stored').selectOption('cloud')
  await expect(dialog).not.toContainText('until somebody opens them')
  await dialog.getByRole('button', { name: 'Change to hybrid' }).click()
  await expect(dialog).toHaveCount(0)
  expect(sent.find(f => f.command === 'sync.hybrid.convert')?.payload).toEqual({
    vault_id: 5, plan: 'a1b2c3d4e5f6', archived_ok: true,
    entries: [{ path: '/Masters', store: 'cloud' }, { path: '/Music', store: 'disk' }, { path: '/Papers', store: 'cloud' }],
  })
  await expect(page.getByLabel('Strategy')).toHaveValue('hybrid')
})

test('a mirror becomes hybrid without a list: everything is on disk already', async ({ page }) => {
  const all = review().entries.map(e => ({ ...e, on_disk: e.files, store: 'disk', fetch_cost: null }))
  const s = server({
    vault: { sync: sync('mirror') },
    review: { from: 'mirror', entries: all, settings: [], limit_bytes: null, conflict_policy: null, asks: false, archived_conditions: [] },
  })
  await open(page, s, '/vaults/5/sync')
  await page.getByRole('button', { name: 'Change to hybrid…' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('Every file is on this server and stays there')
  await expect(dialog.getByRole('combobox')).toHaveCount(0)
  await expect(dialog).not.toContainText('This ends')
  await shot(page, '39-convert-mirror')
  s.state.convert = { error: 'changed', code: 'hybrid_plan_changed' }
  await dialog.getByRole('button', { name: 'Change to hybrid' }).click()
  await expect(dialog).toContainText('The vault has changed meanwhile. Look at it again.')
  s.state.convert = null
  await dialog.getByRole('button', { name: 'Change to hybrid' }).click()
  await expect(dialog).toHaveCount(0)
})

test('a vault that can’t be hybrid says why', async ({ page }) => {
  const s = server({
    vault: { sync: sync('mirror', { conflict_policy: 'ask' }) },
    review: { refused: { code: 'hybrid_conflicts', text: 'vault Studio has 2 open sync conflict(s), and a hybrid vault has none: decide them first' }, entries: [] },
  })
  await open(page, s, '/vaults/5/sync')
  await page.getByRole('button', { name: 'Change to hybrid…' }).click()
  await expect(page.getByRole('dialog')).toContainText('Vault Studio has 2 open sync conflict(s)')
  await expect(page.getByRole('dialog').getByRole('button', { name: 'Change to hybrid' })).toBeDisabled()
})

test('a new bucket vault starts hybrid, and as a cache without encryption', async ({ page }) => {
  await open(page, server(), '/vaults/new?type=s3', ['admin.vaults.self.create'])
  await expect(page.getByLabel('Strategy')).toHaveValue('hybrid')
  await expect(page.getByLabel('On conflict')).toHaveCount(0)
  await page.getByLabel('Strategy').scrollIntoViewIfNeeded()
  await shot(page, '44-new-vault')
  await page.getByRole('switch', { name: /Encrypt/i }).click()
  await expect(page.getByLabel('Strategy')).toHaveValue('cache')
  await expect(page.getByLabel('Strategy').getByRole('option', { name: 'Hybrid' })).toHaveCount(0)
  await page.getByRole('switch', { name: /Encrypt/i }).click()
  await expect(page.getByLabel('Strategy')).toHaveValue('hybrid')
})
