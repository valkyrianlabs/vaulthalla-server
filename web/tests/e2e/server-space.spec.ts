import { expect, test, type Page } from '@playwright/test'
import { NOW, OFFLINE, count, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// "Keep on server" and "Free server space" (design/storage/several-buckets.md section 5) with the console socket scripted
// and no daemon: the marks in the list, the three dialogs with their job, opening a file that is in the buckets only, and
// the "Space on this server" settings. A small model stands for the daemon. Offline only:
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/server-space.spec.ts
// VAULTHALLA_E2E_SHOTS=<directory> saves each screen there at desktop and phone width.

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const GB = 1e9
const EDITOR = ['admin.vaults.self.edit', 'admin.vaults.self.view']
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

interface FileRow {
  name: string
  size: number
  here: boolean
  kept?: boolean
  mime?: string
  dir?: boolean
}

const vault = (over: Record<string, unknown> = {}) => ({
  id: 5, name: 'Family', slug: 'family', fuse_name: null, effective_fuse_name: 'family', description: 'Films and photos',
  type: 's3', owner_id: 7, owner: 'e2e-user', quota: 0, is_active: true, created_at: iso(86_400 * 90), api_key_id: 1, bucket: 'family-aws',
  encrypt_upstream: true, storage_tier_id: null, local_limit_bytes: 100 * GB,
  sync: { strategy: 'cache', conflict_policy: 'ask', interval: '10m', enabled: true, s3_request_budget: {}, max_remote_index_age_seconds: null },
  ...over,
})

const n = (files: number, bytes: number) => ({ files, bytes })
const NONE = n(0, 0)

// What the daemon does, as far as the console sees it.
const server = (rows: FileRow[], over: { status?: Record<string, unknown>; vault?: Record<string, unknown>; steps?: number } = {}) => {
  let job: Record<string, unknown> | null = null
  let id = 40
  let steps = 0
  let finish: () => Record<string, unknown> = () => ({})
  const state = {
    limit: 100 * GB as number | null,
    hold: false, // the job goes on until released
    refuse: null as Answer | null,
    archivedConfirm: '',
  }
  const at = (path: unknown) => rows.find(r => `/${r.name}` === path)
  const view = (row: FileRow, path: string) => ({
    path, folder: Boolean(row.dir), kept: Boolean(row.kept), from: row.kept ? path : null, below: [], files: n(1, row.size),
    on_disk: row.here ? n(1, row.size) : NONE, remotes: [], everything_stays: null,
  })
  const keepReport = (row: FileRow, path: string, over: Record<string, unknown> = {}) => ({
    view: view(row, path), set: false, to_fetch: row.here ? NONE : n(1, row.size),
    sources: row.here ? [] : [{ name: 'b2', files: 1, bytes: row.size, cost: '0.2300' }], currency: 'USD', unpriced: null, free_space: 80 * GB,
    archived: NONE, archived_files: [], unavailable: NONE, fetched: NONE, failed: 0, failures: [], stopped: null, left: NONE, ...over,
  })
  const freeReport = (row: FileRow, path: string, archivedOk: boolean, over: Record<string, unknown> = {}) => {
    const archivedOnly = row.name.startsWith('tape')
    const goes = row.here && !row.kept && (!archivedOnly || archivedOk) ? n(1, row.size) : NONE
    return {
      files: n(1, row.size), on_disk: row.here ? n(1, row.size) : NONE, goes,
      stays: goes.files || !row.here ? [] : [{ reason: row.kept ? 'kept' : 'archived', text: '', remote: null, files: 1, bytes: row.size, paths: [path] }],
      read_back: NONE, read_back_cost: null, currency: 'USD', archived_only: archivedOnly && archivedOk ? n(1, row.size) : NONE,
      archived_conditions: archivedOnly && archivedOk ? ['A restore from “aws” takes up to 48 hours and costs about $0.02 per GB.'] : [],
      freed: NONE, stopped: null, left: 0, ...over,
    }
  }
  const begin = (kind: 'keep' | 'free', path: string, row: FileRow, end: () => Record<string, unknown>) => {
    steps = 0
    finish = end
    job = {
      id: ++id, kind, path, folder: Boolean(row.dir), started_by: 'e2e-user', started_at: iso(0), finished_at: null, done: NONE,
      total: n(1, row.size), stopping: false, error: null, keep: null, free: null,
    }
    return job
  }
  // The last report says who stopped it; a job that ended isn't stopping any more.
  const stopped = (end: Record<string, unknown>, of: Record<string, unknown>) =>
    of.stopping ? Object.fromEntries(Object.entries(end).map(([k, v]) => [k, { ...(v as object), stopped: 'e2e-user stopped it' }])) : end
  const answer = (frame: Frame): Answer | undefined => {
    const p = frame.payload ?? {}
    const path = String(p.path ?? '/')
    switch (frame.command) {
      case 'storage.vault.list':
        return { data: { vaults: [vault(over.vault)] } }
      case 'storage.vault.get':
        return { data: { vault: vault(over.vault) } }
      case 'storage.vault.update':
        state.limit = p.local_limit_bytes as number | null
        return { data: { vault: vault({ local_limit_bytes: state.limit }) } }
      case 'fs.dir.list':
        return {
          data: {
            vault: 'Family', path: '/',
            files: rows.map((r, i) => ({
              id: i + 1, name: r.name, path: `/${r.name}`, type: r.dir ? 'directory' : 'file', size_bytes: r.size, updated_at: iso(86_400 * (i + 1)),
              ...(r.dir ? { file_count: 12, subdirectory_count: 1 } : { mime_type: r.mime ?? 'video/mp4', on_disk: r.here }), kept: Boolean(r.kept),
              ...(r.dir ? {} : { preview: r.mime === 'text/plain' ? { kind: 'text', renderer: 'text', requires: 'download', thumbnail: false } : { kind: 'video', renderer: 'video', requires: 'download', thumbnail: false } }),
            })),
          },
        }
      case 'fs.metadata': {
        const row = at(path)!
        return {
          data: {
            path,
            entry: {
              id: 1, name: row.name, path, type: 'file', size_bytes: row.size, on_disk: row.here, kept: Boolean(row.kept),
              remotes: [
                { id: 1, name: 'aws', state: 'current', verified: true, archive: 'archived' },
                { id: 2, name: 'b2', state: 'current', verified: true, archive: 'readable' },
              ],
            },
          },
        }
      }
      case 'fs.keep.show':
        return { data: { view: view(at(path)!, path) } }
      case 'fs.keep.clear': {
        const row = at(path)!
        row.kept = false
        return { data: { view: view(row, path) } }
      }
      case 'fs.keep.set': {
        const row = at(path)!
        if (state.refuse && p.apply) return state.refuse
        const report = keepReport(row, path)
        if (!p.apply) return { data: { report, job: null } }
        row.kept = p.keep !== false
        if (row.here) return { data: { report: { ...report, set: true }, job: null } }
        return {
          data: {
            report: { ...report, set: true },
            job: begin('keep', path, row, () => {
              row.here = true
              return { keep: keepReport(row, path, { set: true, fetched: n(1, row.size) }) }
            }),
          },
        }
      }
      case 'fs.free': {
        const row = at(path)!
        if (p.apply && p.archived_ok && p.confirm !== 'Family') return { error: 'confirm', code: 'archived_only' }
        const report = freeReport(row, path, p.archived_ok === true)
        if (!p.apply || !report.goes.files) return { data: { report, job: null } }
        return {
          data: {
            report,
            job: begin('free', path, row, () => {
              row.here = false
              return { free: { ...report, freed: n(1, row.size) } }
            }),
          },
        }
      }
      case 'fs.local.job.get':
        if (job && job.finished_at === null && !(state.hold && !job.stopping) && ++steps >= 2) job = { ...job, done: job.total, finished_at: iso(0), ...stopped(finish(), job), stopping: false }
        else if (job && job.finished_at === null) job = { ...job, done: n(0, Math.round((job.total as { bytes: number }).bytes * 0.4)) }
        return { data: { job } }
      case 'fs.local.job.stop':
        if (job) job = { ...job, stopping: true }
        return { data: { job } }
      case 'fs.local.status': {
        const sum = (list: FileRow[]) => n(list.length, list.reduce((a, r) => a + r.size, 0))
        return {
          data: {
            status: {
              cannot: null, files: sum(rows.filter(r => !r.dir)), on_disk: sum(rows.filter(r => !r.dir && r.here)),
              kept: sum(rows.filter(r => !r.dir && r.here && r.kept)), limit_bytes: state.limit, checked: null, ...over.status,
            },
          },
        }
      }
    }
    return undefined
  }
  return { answer, state, rows, startOther: () => begin('free', '/Photos', { name: 'Photos', size: 9 * GB, here: true, dir: true }, () => ({})) }
}

const files = (): FileRow[] => [
  { name: 'Photos', size: 9 * GB, here: true, dir: true, kept: true },
  { name: 'birthday.mp4', size: 4 * GB, here: true, kept: true },
  { name: 'holiday.mp4', size: 23 * GB, here: false },
  { name: 'notes.txt', size: 1200, here: false, mime: 'text/plain' },
  { name: 'tape-01.mkv', size: 20 * GB, here: true },
  { name: 'wedding.mp4', size: 12 * GB, here: true },
]

const open = async (page: Page, s: ReturnType<typeof server>, path = '/files/5', role = EDITOR) => {
  const sent = await scriptWs(page, command => command !== 'auth.refresh', s.answer, { superAdmin: role })
  await page.goto(path)
  return sent
}
const row = (page: Page, name: string) => page.getByRole('option').filter({ hasText: name })
const act = async (page: Page, name: string, action: RegExp) => {
  await row(page, name).click({ button: 'right' })
  await page.getByRole('menuitem', { name: action }).click()
}

test('the list marks what is in the buckets only and what is kept, and nothing else', async ({ page }) => {
  await open(page, server(files()))
  await expect(row(page, 'holiday.mp4').getByRole('img', { name: 'In the buckets only' })).toBeVisible()
  await expect(row(page, 'birthday.mp4').getByRole('img', { name: 'Kept on this server' })).toBeVisible()
  await expect(row(page, 'wedding.mp4').getByRole('img')).toHaveCount(0)
  await shot(page, '01-files')
  await row(page, 'wedding.mp4').click({ button: 'right' })
  await expect(page.getByRole('menuitem', { name: /Keep on server/ })).toBeVisible()
  await expect(page.getByRole('menuitem', { name: /Free server space/ })).toBeVisible()
  await shot(page, '02-menu')
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: 'Clear selection' }).click()
  await page.getByRole('button', { name: 'Grid view' }).click()
  await expect(row(page, 'holiday.mp4').getByRole('img', { name: 'In the buckets only' })).toBeVisible()
  await shot(page, '02b-grid')
})

test('keeping a file says what it downloads and costs, then runs and marks it', async ({ page }) => {
  const s = server(files())
  const sent = await open(page, s)
  await act(page, 'holiday.mp4', /Keep on server/)
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('This server downloads 1 file')
  await expect(dialog).toContainText('From bucket “b2”')
  await expect(dialog).toContainText('about $0.23')
  expect(sent.filter(f => f.command === 'fs.keep.set').every(f => f.payload?.apply !== true)).toBe(true)
  await shot(page, '03-keep')
  s.state.hold = true
  await dialog.getByRole('button', { name: /Download 23 GB and keep/ }).click()
  await expect(dialog.getByTestId('local-job')).toContainText('9.2 GB of 23 GB')
  await shot(page, '04-keep-running')
  s.state.hold = false
  await expect(dialog.getByTestId('server-space-result')).toContainText('This server downloaded 1 file')
  await shot(page, '05-keep-done')
  await dialog.getByRole('button', { name: 'Close' }).last().click()
  await expect(row(page, 'holiday.mp4').getByRole('img', { name: 'Kept on this server' })).toBeVisible()
})

test('freeing several items: what goes, what stays and why, then the job of each', async ({ page }) => {
  const sent = await open(page, server(files()))
  await row(page, 'birthday.mp4').click()
  await row(page, 'wedding.mp4').click({ modifiers: ['ControlOrMeta'] })
  await row(page, 'tape-01.mkv').click({ modifiers: ['ControlOrMeta'] })
  await page.getByRole('button', { name: 'On server' }).click()
  await page.getByRole('menuitem', { name: /Free server space/ }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('1 file can go')
  await expect(dialog).toContainText('Kept on this server by a setting')
  await expect(dialog).toContainText('Every copy in the buckets is archived')
  await shot(page, '06-free')
  await dialog.getByRole('button', { name: /Free 12 GB/ }).click()
  await expect(dialog.getByTestId('server-space-result')).toContainText('Freed 12 GB. 1 file is no longer on this server’s disk.')
  await shot(page, '07-free-done')
  expect(sent.filter(f => f.command === 'fs.free' && f.payload?.apply).length).toBe(3)
})

test('archived-only files need the vault’s name', async ({ page }) => {
  const sent = await open(page, server(files()))
  await act(page, 'tape-01.mkv', /Free server space/)
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('switch').click()
  await expect(dialog).toContainText('takes up to 48 hours')
  const go = dialog.getByRole('button', { name: /^Free 20 GB/ })
  await expect(go).toBeDisabled()
  await dialog.getByLabel(/Type the vault’s name/).fill('Family')
  await shot(page, '08-free-archived')
  await go.click()
  await expect(dialog.getByTestId('server-space-result')).toContainText('Freed 20 GB')
  expect(sent.find(f => f.command === 'fs.free' && f.payload?.apply)?.payload).toMatchObject({ archived_ok: true, confirm: 'Family' })
})

test('a job stops after its file, and somebody else’s is shown instead of a start', async ({ page }) => {
  const s = server(files())
  s.state.hold = true
  s.startOther()
  const sent = await open(page, s)
  await act(page, 'wedding.mp4', /Free server space/)
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('This vault does one thing like this at a time')
  await expect(dialog.getByRole('button', { name: /^Free 12/ })).toBeDisabled()
  await shot(page, '09-busy')
  s.state.hold = false
  await expect(dialog.getByRole('button', { name: /^Free 12/ })).toBeEnabled()
  s.state.hold = true
  await dialog.getByRole('button', { name: /^Free 12/ }).click()
  await dialog.getByRole('button', { name: 'Stop' }).click()
  await expect(dialog.getByTestId('server-space-result')).toBeVisible()
  expect(count(sent, 'fs.local.job.stop')).toBe(1)
})

test('a stop ends the rest of a selection too', async ({ page }) => {
  const s = server(files())
  s.state.hold = true
  const sent = await open(page, s)
  await row(page, 'holiday.mp4').click()
  await row(page, 'notes.txt').click({ modifiers: ['ControlOrMeta'] })
  await page.getByRole('button', { name: 'On server' }).click()
  await page.getByRole('menuitem', { name: /Keep on server/ }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('button', { name: /and keep/ }).click()
  await expect(dialog).toContainText('Item 1 of 2')
  await dialog.getByRole('button', { name: 'Stop' }).click()
  await expect(dialog.getByTestId('server-space-result')).toContainText('e2e-user stopped it')
  await expect(dialog.getByTestId('server-space-result')).toContainText('One item was not started.')
  expect(sent.filter(f => f.command === 'fs.keep.set' && f.payload?.apply).length).toBe(1)
})

test('stop keeping deletes nothing and says so', async ({ page }) => {
  const sent = await open(page, server(files()))
  await act(page, 'birthday.mp4', /Stop keeping/)
  await expect(page.getByRole('dialog')).toContainText('Nothing is deleted now')
  await shot(page, '10-stop-keeping')
  await page.getByRole('dialog').getByRole('button', { name: 'Stop keeping' }).click()
  await expect(row(page, 'birthday.mp4').getByRole('img')).toHaveCount(0)
  expect(count(sent, 'fs.keep.clear')).toBe(1)
})

test('a file in the buckets only: asked before a big one, said while a small one comes, and refused in plain words', async ({ page }) => {
  let answer: { status: number; body: string } | null = null
  await page.route(/\/download\/content/, async route => {
    while (!answer) await new Promise(resolve => setTimeout(resolve, 50))
    await route.fulfill({ ...answer, contentType: 'application/json' }).catch(() => undefined)
  })
  await open(page, server(files()))
  await row(page, 'holiday.mp4').getByRole('button', { name: 'holiday.mp4' }).click()
  const sheet = page.getByRole('dialog')
  await expect(sheet).toContainText('This file isn’t on this server')
  await expect(sheet.getByTestId('bucket-states')).toContainText('Up to date, archived')
  await shot(page, '11-open-big')
  await page.keyboard.press('Escape')

  await row(page, 'notes.txt').getByRole('button', { name: 'notes.txt' }).click()
  await expect(sheet.getByTestId('get-first')).toContainText('downloading this file from a bucket')
  await shot(page, '12-open-waiting')
  answer = { status: 507, body: JSON.stringify({ code: 'fetch_no_space', error: 'x' }) }
  await expect(sheet).toContainText('this server’s disk has no room for it')
  await shot(page, '13-open-no-space')
})

test('without the right to change the vault nothing is offered', async ({ page }) => {
  await open(page, server(files()), '/files/5', [])
  await expect(row(page, 'holiday.mp4').getByRole('img', { name: 'In the buckets only' })).toBeVisible()
  await row(page, 'wedding.mp4').click({ button: 'right' })
  await expect(page.getByRole('menuitem', { name: /Preview/ })).toBeVisible()
  await expect(page.getByRole('menuitem', { name: /server/ })).toHaveCount(0)
})

const panel = (page: Page) => page.locator('#server-space')
const show = async (page: Page, name: string) => {
  if (!process.env.VAULTHALLA_E2E_SHOTS) return
  for (const [size, width] of [['desktop', 1280], ['phone', 390]] as const) {
    await page.setViewportSize({ width, height: 860 })
    await panel(page).screenshot({ path: `${process.env.VAULTHALLA_E2E_SHOTS}/${name}-${size}.png` })
  }
  await page.setViewportSize({ width: 1280, height: 860 })
}

test('the vault’s settings: how much is here, the limit, and why it can’t be met', async ({ page }) => {
  const s = server(files(), {
    status: {
      files: n(5210, 480 * GB), on_disk: n(1840, 131 * GB), kept: n(310, 96 * GB),
      checked: { at: iso(240), on_disk_bytes: 131 * GB, stays: [{ reason: 'kept', files: 310, bytes: 96 * GB }, { reason: 'not_uploaded', files: 12, bytes: 35 * GB }] },
    },
  })
  const sent = await open(page, s, '/vaults/5/settings')
  await expect(panel(page)).toContainText('131 GB of 480 GB on this server')
  await expect(panel(page)).toContainText('The limit can’t be met now: 31 GB more')
  await show(page, '14-settings')
  await panel(page).getByLabel('Limit', { exact: true }).fill('200')
  await panel(page).getByRole('button', { name: 'Change limit' }).click()
  await expect.poll(() => sent.find(f => f.command === 'storage.vault.update')?.payload).toEqual({ id: 5, local_limit_bytes: 200 * GB })
  await panel(page).getByRole('button', { name: 'Remove limit' }).click()
  await expect.poll(() => sent.filter(f => f.command === 'storage.vault.update').at(-1)?.payload).toEqual({ id: 5, local_limit_bytes: null })
  await expect(panel(page).getByRole('button', { name: 'Set limit' })).toBeVisible()
  await show(page, '15-settings-no-limit')
})

test('a limit from before sizes counted in 1000 keeps its bytes until somebody changes it', async ({ page }) => {
  const s = server(files(), { vault: { quota: 50 * 1024 ** 3 }, status: { limit_bytes: 100 * 1024 ** 3 } })
  const sent = await open(page, s, '/vaults/5/settings')
  const limit = panel(page).getByLabel('Limit', { exact: true })
  const unit = panel(page).getByLabel('Limit unit')
  await expect(limit).toHaveValue('100')
  await expect(unit).toHaveValue('GiB')
  await expect(panel(page)).toContainText('That is 107 GB.')
  await expect(panel(page).getByRole('button', { name: 'Change limit' })).toBeDisabled()
  await expect(page.getByText('That is 53.7 GB.')).toBeVisible() // the quota
  await show(page, '17-settings-earlier-limit')
  await limit.fill('200')
  await expect(panel(page)).toContainText('That is 215 GB.')
  await unit.selectOption('GB')
  await expect(unit.getByRole('option')).toHaveText(['MB', 'GB', 'TB'])
  await panel(page).getByRole('button', { name: 'Change limit' }).click()
  await expect.poll(() => sent.find(f => f.command === 'storage.vault.update')?.payload).toEqual({ id: 5, local_limit_bytes: 200 * GB })
})

test('a vault where nothing can leave says why in one sentence', async ({ page }) => {
  await open(page, server(files(), { status: { cannot: { reason: 'readable_names', text: '' } } }), '/vaults/5/settings')
  await expect(panel(page)).toContainText('the bucket holds them under their own names')
  await expect(panel(page).getByRole('textbox')).toHaveCount(0)
  await show(page, '16-settings-cannot')
})

test('a local vault has no such panel', async ({ page }) => {
  await open(page, server(files(), { vault: { type: 'local' } }), '/vaults/5/settings')
  await expect(page.getByRole('heading', { name: 'General' })).toBeVisible()
  await expect(panel(page)).toHaveCount(0)
})
