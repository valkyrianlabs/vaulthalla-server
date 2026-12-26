import { expect, test, type Page } from '@playwright/test'
import { NOW, OFFLINE, count, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// The vault's trash in Files and its setting (.claude/context/trash.md) with the console socket scripted and no daemon.
// Offline only: VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/trash.spec.ts
// VAULTHALLA_E2E_SHOTS=<directory> saves each screen there at desktop and phone width.

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const HOUR = 3600
const DAY = 24 * HOUR
const GIB = 1024 ** 3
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

const item = (id: number, path: string, over: Record<string, unknown> = {}) => ({
  id, path, name: path.split('/').at(-1), size_bytes: 2_400_000, trashed_at: iso(2 * HOUR), trashed_by: 'ann', cause: 'deleted',
  seconds_left: 22 * HOUR, name_in_use: false, earlier_content: false, file: null as string | null, content: 'here', bucket: null, cost: null, conditions: [], ...over,
})
type Item = ReturnType<typeof item>

const vault = {
  id: 5, name: 'Family', slug: 'family', fuse_name: null, effective_fuse_name: 'family', description: 'Films and photos',
  type: 's3', owner_id: 7, owner: 'e2e-user', quota: 0, is_active: true, created_at: iso(90 * DAY), api_key_id: 1, bucket: 'family-aws',
  encrypt_upstream: true, storage_tier_id: null, local_limit_bytes: null,
  sync: { strategy: 'cache', conflict_policy: 'ask', interval: '10m', enabled: true, s3_request_budget: {}, max_remote_index_age_seconds: null },
}

// What the daemon does, as far as the console sees it.
const server = (items: Item[], keepOver: Record<string, unknown> = {}) => {
  const state = {
    items,
    keep: {
      seconds: DAY, setting_seconds: null, server_seconds: DAY, least_seconds: HOUR, max_bytes: null, limit_bytes: 200 * GIB, warning: null,
      managed_by: null, ...keepOver,
    } as Record<string, unknown>,
    check: 'Deleted files can be restored from the trash for 24 hours.',
    whole: {
      keep: '24h', keep_seconds: DAY, max_size: '5%', low_space: '10%', limit_bytes: 200 * GIB,
      disk: { size_bytes: 4000 * GIB, used_bytes: 2600 * GIB, free_bytes: 1400 * GIB, low_below_bytes: 400 * GIB, low: false, kept_free_bytes: 5 * GIB, full: false, warning: '' },
      files: 214, bytes: 96 * GIB, here_bytes: 61 * GIB, bucket_bytes: 48 * GIB,
      vaults: [
        { vault_id: 5, name: 'Family', files: 180, bytes: 80 * GIB, here_bytes: 45 * GIB, bucket_bytes: 48 * GIB, keep_seconds: DAY, own_time: false, managed: false },
        { vault_id: 6, name: 'Scans', files: 30, bytes: 14 * GIB, here_bytes: 14 * GIB, bucket_bytes: 0, keep_seconds: 7 * DAY, own_time: true, managed: false },
        { vault_id: 9, name: 'Studio copy', files: 4, bytes: 2 * GIB, here_bytes: 2 * GIB, bucket_bytes: 0, keep_seconds: DAY, own_time: false, managed: true },
      ],
    } as Record<string, unknown> & { vaults: Record<string, unknown>[] },
    files: ['notes.txt'],
  }
  const answer = (frame: Frame): Answer | undefined => {
    const p = frame.payload ?? {}
    switch (frame.command) {
      case 'storage.vault.list':
        return { data: { vaults: [vault] } }
      case 'storage.vault.get':
        return { data: { vault } }
      case 'fs.dir.list':
        return {
          data: {
            vault: 'Family', path: '/',
            files: state.files.map((name, i) => ({ id: i + 1, name, path: `/${name}`, type: 'file', size_bytes: 1200, updated_at: iso(DAY), mime_type: 'text/plain' })),
          },
        }
      case 'fs.entry.delete':
        state.items = [item(900, String(p.path)), ...state.items]
        state.files = state.files.filter(f => `/${f}` !== p.path)
        return { data: { path: p.path } }
      case 'trash.list':
        return {
          data: {
            trash: {
              keep: state.keep, files: state.items.length, bytes: state.items.reduce((n, i) => n + i.size_bytes, 0), here_bytes: 0,
              bucket_bytes: 0,
              items: state.items, next: null, currency: 'USD', unpriced: null,
            },
          },
        }
      case 'trash.restore': {
        const ids = p.ids as number[]
        const back = state.items.filter(i => ids.includes(i.id))
        state.items = state.items.filter(i => !ids.includes(i.id))
        return {
          data: {
            result: {
              files: back.map(i => ({
                id: i.id, path: i.path, in_place: Boolean(p.in_place && i.file),
                restored_to: p.in_place && i.file ? i.file : i.name_in_use ? i.path.replace(/(\.\w+)$/, ' (restored)$1') : i.path,
                archived: i.content === 'archived' ? 'DEEP_ARCHIVE' : null, error: null,
              })),
              restored: back.length, failed: 0, left: [],
            },
          },
        }
      }
      case 'trash.empty': {
        const ids = p.all ? state.items.map(i => i.id) : (p.ids as number[])
        if (!p.confirm)
          return { error: `${ids.length} files are deleted for good, on this server and in every bucket. This can't be undone.`, code: 'trash_empty' }
        const gone = state.items.filter(i => ids.includes(i.id))
        state.items = state.items.filter(i => !ids.includes(i.id))
        return { data: { result: { files: gone.length, bytes: 0, kept: 0 } } }
      }
      case 'trash.check':
        return { data: { check: { undo: true, files: 1, too_large: 0, low_space: false, seconds: DAY, text: state.check } } }
      case 'trash.server.get':
        return { data: { server: state.whole } }
      case 'trash.server.set':
        if (p.keep && !p.confirm)
          return { error: 'Files will stay in the trash for 2 hours instead of 24 hours, in every vault without a time of its own. 171 files (74 GB) have been in it for longer, and go with the next sync. That can\'t be undone.', code: 'trash_keep_less' }
        state.whole = { ...state.whole, keep: String(p.keep ?? state.whole.keep), keep_seconds: p.keep === '2h' ? 2 * HOUR : state.whole.keep_seconds, max_size: String(p.max_size ?? state.whole.max_size) }
        return { data: { server: state.whole } }
      case 'settings.get':
        return { data: { settings: {} } }
      case 'trash.keep.get':
        return { data: { keep: state.keep } }
      case 'trash.keep.set':
        if ('max_bytes' in p) {
          state.keep = { ...state.keep, max_bytes: p.max_bytes, limit_bytes: p.max_bytes ?? 200 * GIB }
          return { data: { keep: state.keep } }
        }
        if (p.seconds !== null && Number(p.seconds) < Number(state.keep.seconds) && !p.confirm)
          return { error: 'Files that have waited longer than 1 hour go with the next sync.', code: 'trash_keep_less' }
        state.keep = { ...state.keep, setting_seconds: p.seconds, seconds: p.seconds ?? DAY, warning: p.seconds === HOUR ? 'A deleted file can be restored for 1 hour only.' : null }
        return { data: { keep: state.keep } }
    }
    return undefined
  }
  return { answer, state }
}

const full = () => [
  item(31, '/Photos/2026/lake.jpg'),
  item(30, '/Taxes/2025.xlsx', { cause: 'replaced', trashed_by: 'ben', name_in_use: true, seconds_left: 40 * 60 }),
  item(29, '/Films/wedding.mp4', { size_bytes: 12 * 1024 ** 3, content: 'bucket', bucket: 'family-aws', cost: '$1.08' }),
  item(28, '/Films/tape-01.mkv', {
    size_bytes: 20 * 1024 ** 3, content: 'archived', bucket: 'family-aws', cause: 'sync', trashed_by: null,
    conditions: ['A restore from Deep Archive takes up to 48 hours and costs about $0.02 per GB.'],
  }),
]

const open = async (page: Page, s: ReturnType<typeof server>, path = '/files/5') => {
  const sent = await scriptWs(page, command => command !== 'auth.refresh', s.answer, { superAdmin: EDITOR })
  await page.goto(path)
  return sent
}
const openTrash = async (page: Page, s: ReturnType<typeof server>) => {
  const sent = await open(page, s)
  await page.getByRole('button', { name: 'Trash' }).click()
  return { sent, sheet: page.getByTestId('trash') }
}
const row = (page: Page, name: string) => page.getByTestId('trash-item').filter({ hasText: name })

test('each file says who, how long it has left and what bringing it back takes', async ({ page }) => {
  const { sheet } = await openTrash(page, server(full()))
  await expect(sheet).toContainText('stays here for 24 hours')
  await expect(row(page, 'lake.jpg')).toContainText('22 hours left')
  await expect(row(page, 'lake.jpg')).toContainText('Deleted by ann')
  await expect(row(page, 'lake.jpg')).toContainText('In /Photos/2026')
  await expect(row(page, '2025.xlsx')).toContainText('40 minutes left')
  await expect(row(page, '2025.xlsx')).toContainText('it comes back beside it')
  await expect(row(page, 'wedding.mp4')).toContainText('restoring downloads it, about $1.08')
  await expect(row(page, 'tape-01.mkv')).toContainText('takes up to 48 hours')
  await expect(row(page, 'tape-01.mkv')).toContainText('Removed by sync')
  await shot(page, '01-trash')
})

test('one file is restored, and says so when it came back under another name', async ({ page }) => {
  const s = server(full())
  const { sent } = await openTrash(page, s)
  await row(page, '2025.xlsx').getByRole('button', { name: 'Restore' }).click()
  await expect(page.getByText('/Taxes/2025.xlsx came back as /Taxes/2025 (restored).xlsx')).toBeVisible()
  await expect(row(page, '2025.xlsx')).toHaveCount(0)
  expect(sent.find(f => f.command === 'trash.restore')?.payload).toEqual({ vault_id: 5, ids: [30] })
})

test('what a file held before goes back into it, or beside it', async ({ page }) => {
  const s = server([
    item(41, '/Taxes/2025.xlsx', { cause: 'replaced', earlier_content: true, file: '/Taxes/2025.xlsx', name_in_use: true }),
    item(40, '/Taxes/2024.xlsx', { cause: 'sync', trashed_by: null, earlier_content: true, file: '/Taxes/Done/2024.xlsx' }),
  ])
  const { sent } = await openTrash(page, s)
  await expect(row(page, '2025.xlsx')).toContainText('What this file held before it was replaced.')
  await expect(row(page, '2025.xlsx')).toContainText('Replaced by ann')
  await expect(row(page, '2024.xlsx')).toContainText('The file is now /Taxes/Done/2024.xlsx.')
  await shot(page, '06-earlier')
  await row(page, '2024.xlsx').getByRole('button', { name: 'Put back' }).click()
  await expect(page.getByText('/Taxes/Done/2024.xlsx has its earlier content again')).toBeVisible()
  await row(page, '2025.xlsx').getByRole('button', { name: 'Restore beside it' }).click()
  await expect(page.getByText('came back as /Taxes/2025 (restored).xlsx')).toBeVisible()
  expect(sent.filter(f => f.command === 'trash.restore').map(f => f.payload)).toEqual([
    { vault_id: 5, ids: [40], in_place: true },
    { vault_id: 5, ids: [41] },
  ])
})

test('several are deleted for good only after the daemon’s own question', async ({ page }) => {
  const s = server(full())
  const { sent, sheet } = await openTrash(page, s)
  await sheet.getByLabel('Select lake.jpg').check()
  await sheet.getByLabel('Select wedding.mp4').check()
  await expect(sheet).toContainText('2 selected')
  await shot(page, '02-selected')
  await sheet.getByRole('button', { name: 'Delete for good…' }).click()
  const question = page.getByRole('dialog', { name: 'Delete 2 files for good?' })
  await expect(question).toContainText('on this server and in every bucket')
  await shot(page, '03-question')
  await question.getByRole('button', { name: 'Cancel' }).click()
  expect(s.state.items.length).toBe(4)
  await sheet.getByRole('button', { name: 'Delete for good…' }).click()
  await question.getByRole('button', { name: 'Delete for good' }).click()
  await expect(page.getByText('Deleted 2 files for good')).toBeVisible()
  await expect(page.getByTestId('trash-item')).toHaveCount(2)
  expect(sent.filter(f => f.command === 'trash.empty' && f.payload?.confirm).length).toBe(1)
})

test('deleting in Files says in the server’s words what can be undone', async ({ page }) => {
  const s = server([])
  await open(page, s)
  const file = page.getByRole('option').filter({ hasText: 'notes.txt' })
  await file.click({ button: 'right' })
  await page.getByRole('menuitem', { name: /^Delete/ }).click()
  await expect(page.getByRole('dialog')).toContainText('can be restored from the trash for 24 hours')
  await shot(page, '04-delete')
  await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click()
  s.state.check = 'notes.txt (12 GB) is too large for the trash (8 GB), so this can’t be undone.'
  await file.click({ button: 'right' })
  await page.getByRole('menuitem', { name: /^Delete/ }).click()
  await expect(page.getByRole('dialog')).toContainText('too large for the trash (8 GB), so this can’t be undone')
  await shot(page, '06-too-large')
  await page.getByRole('dialog').getByRole('button', { name: 'Delete' }).click()
  await page.getByRole('button', { name: 'Trash' }).click()
  await expect(row(page, 'notes.txt')).toBeVisible()
})

test('a copy of another server’s vault only shows its trash', async ({ page }) => {
  const { sheet } = await openTrash(page, server(full(), { managed_by: 'This vault is a copy of another server’s. That server decides' }))
  await expect(sheet).toContainText('This vault is a copy of another server’s. That server decides.')
  await expect(sheet.getByRole('button', { name: 'Restore' })).toHaveCount(0)
  await expect(sheet.getByRole('checkbox')).toHaveCount(0)
  await expect(sheet.getByRole('button', { name: /Empty/ })).toHaveCount(0)
})

test('the vault’s time: longer at once, shorter after a question, never under its least', async ({ page }) => {
  const s = server([])
  const sent = await open(page, s, '/vaults/5/settings')
  const select = page.getByLabel('Keep files for')
  await expect(select).toBeVisible()
  await expect(select.getByRole('option', { name: 'No trash' })).toHaveCount(0)
  await expect(page.locator('#trash')).toContainText('At least 1 hour in this vault')
  await select.selectOption({ label: '7 days' })
  await expect(page.getByText('Trash setting saved')).toBeVisible()
  expect(s.state.keep.setting_seconds).toBe(7 * DAY)
  await select.selectOption({ label: '1 hour' })
  const question = page.getByRole('dialog', { name: 'Keep less in the trash?' })
  await question.getByRole('button', { name: 'Cancel' }).click()
  await expect(select).toHaveValue(String(7 * DAY))
  await select.selectOption({ label: '1 hour' })
  await question.getByRole('button', { name: 'Change' }).click()
  await expect(page.locator('#trash')).toContainText('for 1 hour only')
  await page.locator('#trash').scrollIntoViewIfNeeded()
  await shot(page, '05-setting')
  expect(count(sent, 'trash.keep.set')).toBe(4)
  await page.getByLabel('At most, in GB').fill('20')
  await page.locator('#trash').getByRole('button', { name: 'Save' }).click()
  await expect(page.locator('#trash')).toContainText('can take 20.0 GB')
  expect(sent.filter(f => f.command === 'trash.keep.set').at(-1)?.payload).toEqual({ vault_id: 5, max_bytes: 20 * GIB, confirm: false })
})

const openServer = async (page: Page, s: ReturnType<typeof server>, path: string, superAdmin: true | string[] = true) => {
  const sent = await scriptWs(page, command => command !== 'auth.refresh', s.answer, { superAdmin })
  await page.goto(path)
  return sent
}

test('the server’s setting says how much goes before it changes', async ({ page }) => {
  const s = server([])
  const sent = await openServer(page, s, '/settings')
  const panel = page.getByTestId('server-trash-settings')
  await expect(panel).toContainText('200 GB now')
  await panel.getByLabel('Keep files for').selectOption({ label: '2 hours' })
  await panel.getByRole('button', { name: 'Save the trash settings' }).click()
  const question = page.getByRole('dialog', { name: 'Keep less in the trash?' })
  await expect(question).toContainText('171 files (74 GB)')
  await shot(page, '07-server-question')
  await question.getByRole('button', { name: 'Change' }).click()
  await expect(page.getByText('Trash settings saved')).toBeVisible()
  expect(sent.filter(f => f.command === 'trash.server.set').at(-1)?.payload).toEqual({ keep: '2h', max_size: null, low_space: null, confirm: true })
  await expect(panel.getByLabel('Keep files for')).toHaveValue(String(2 * HOUR))
  await shot(page, '08-server-setting')
})

test('storage shows the trash as a figure of its own, with a button to empty it', async ({ page }) => {
  const s = server(full())
  const sent = await openServer(page, s, '/health/storage', ['admin.stats.view', ...EDITOR])
  const panel = page.getByTestId('server-trash')
  await expect(panel).toContainText('of 3.91 TB')
  await expect(panel).toContainText('61.0 GB')
  await expect(panel).toContainText('your provider bills it')
  await expect(panel.getByRole('button', { name: 'Empty the trash of Studio copy' })).toHaveCount(0)
  await panel.scrollIntoViewIfNeeded()
  await shot(page, '09-storage')
  await panel.getByRole('button', { name: 'Empty the trash of Family' }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Delete for good' }).click()
  await expect(page.getByText('Deleted 4 files for good')).toBeVisible()
  expect(sent.filter(f => f.command === 'trash.empty').at(-1)?.payload).toEqual({ vault_id: 5, all: true, confirm: true })
  s.state.whole = { ...s.state.whole, disk: { size_bytes: 4000 * GIB, used_bytes: 3962 * GIB, free_bytes: 38 * GIB, low_below_bytes: 400 * GIB, low: true, kept_free_bytes: 5 * GIB, full: false, warning: 'This server is low on disk space: 38GB free. 12GB of trash was emptied early.' } }
  await page.reload()
  await expect(panel).toContainText('38GB free. 12GB of trash was emptied early. The oldest files leave the trash early until 400 GB are free again.')
  await shot(page, '10-storage-low')
})
