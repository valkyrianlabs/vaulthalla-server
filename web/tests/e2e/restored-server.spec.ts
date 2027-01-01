import { expect, test, type Page } from '@playwright/test'
import { NOW, OFFLINE, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// Health → Storage of a server that was restored from an older backup (design/sync/restored-server.md), scripted.
// Offline only: VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/restored-server.spec.ts
// VAULTHALLA_E2E_SHOTS=<directory> saves each screen there at desktop and phone width.

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const ADMIN = ['admin.stats.view', 'admin.stats.manage', 'admin.vaults.self.edit', 'admin.vaults.self.view']
const iso = (daysAgo: number) => new Date((NOW - daysAgo * 86_400) * 1000).toISOString()

const shot = async (page: Page, name: string) => {
  const dir = process.env.VAULTHALLA_E2E_SHOTS
  if (!dir) return
  for (const [size, width, height] of [['desktop', 1280, 860], ['phone', 390, 844]] as const) {
    await page.setViewportSize({ width, height })
    await page.getByTestId('restored-server').scrollIntoViewIfNeeded()
    await page.waitForTimeout(400)
    await page.screenshot({ path: `${dir}/${name}-${size}.png` })
  }
  await page.setViewportSize({ width: 1280, height: 860 })
}

const plan = (over: Record<string, unknown> = {}) => ({
  files_new: 0, bytes_new: 0, files_changed: 0, files_deleted: 0, moved: 0, folders_new: 0, folders_deleted: 0, conflicts: 0,
  nothing_deleted: false, ...over,
})
type Blocker = { code: string; message: string }
const ahead = (id: number, name: string, over: { plan?: unknown; blockers?: Blocker[]; moved?: boolean } = {}) => ({
  vault_id: id, vault_name: name, started: false,
  buckets: [{
    remote_id: id, remote: 'main', bucket: `${name.toLowerCase()}-bucket`, epoch: 41, published_at: iso(1), known_epoch: 34, known_at: iso(9),
    found_at: NOW - 600, moved_at: over.moved ? NOW - 60 : null, blockers: over.blockers ?? [], plan: over.plan === undefined ? plan() : over.plan,
  }],
})

const server = (vaults: ReturnType<typeof ahead>[], unasked: unknown[] = []) => {
  const state = { vaults, waiting: true, shows: false }   // shows: another server is noticed with the first answer
  const second = () => state.vaults.some(v => v.buckets.some(b => b.moved_at !== null))
  const card = () => ({
    id: 'system.storage', title: 'Storage', severity: state.waiting ? 'error' : 'healthy', available: true, summary: '', metrics: [], warnings: [],
    errors: state.waiting ? [{ code: 'system.storage.bucket_ahead', severity: 'error', title: 'A bucket is newer than this server', message: 'The buckets of vaults "photos" and "films" hold a newer state than this server remembers.' }] : [],
  })
  const answer = (frame: Frame): Answer | undefined => {
    const p = frame.payload ?? {}
    if (frame.command === 'stats.dashboard.overview') return { data: { stats: { overall_status: state.waiting ? 'error' : 'healthy', sections: [], attention: [], cards: [card()] } } }
    if (frame.command !== 'vault.remote.catch_up_all') return undefined
    if (!p.confirm) return { data: { started: false, second_server: second(), vaults: state.vaults, unasked } }
    if (state.shows) for (const v of state.vaults) v.buckets[0].moved_at = NOW
    if (second() && !p.other_server_off)
      return { error: 'a bucket changed while this server only watched', code: 'bucket_still_changing' }
    const can = (v: ReturnType<typeof ahead>) => v.buckets.every(b => b.blockers.every(x => x.code === 'bucket_still_changing' && p.other_server_off))
    const answered = state.vaults.map(v => ({ ...v, started: can(v) }))
    state.vaults = state.vaults.filter(v => !can(v))
    state.waiting = state.vaults.length > 0
    return { data: { started: true, second_server: false, vaults: answered, unasked } }
  }
  return { answer, state }
}

const open = async (page: Page, s: ReturnType<typeof server>) => {
  const sent = await scriptWs(page, command => command !== 'auth.refresh', s.answer, { superAdmin: ADMIN })
  await page.goto('/health/storage')
  return { sent, panel: page.getByTestId('restored-server') }
}
const last = (sent: Frame[]) => sent.filter(f => f.command === 'vault.remote.catch_up_all').at(-1)?.payload

test('one answer takes the newer files of every vault in', async ({ page }) => {
  const s = server([
    ahead(5, 'Family', { plan: plan({ files_new: 132, bytes_new: 4_800_000_000, files_changed: 6, files_deleted: 11 }) }),
    ahead(6, 'Scans', { plan: plan({ files_new: 3, bytes_new: 12_000_000, conflicts: 1 }) }),
  ])
  const { sent, panel } = await open(page, s)
  await expect(page.getByRole('heading', { name: 'Was this server restored from a backup?' })).toBeVisible()
  await expect(panel).toContainText('Family')
  await expect(panel).toContainText('132')
  await expect(panel).toContainText('11 files deleted since the backup go to the trash here')
  const start = page.getByTestId('restored-server-start')
  await expect(start).toBeDisabled()
  await shot(page, '01-question')
  await panel.getByLabel(/only server running with this database/).check()
  await start.click()
  await expect(panel).toContainText('Nothing waits for an answer any more.')
  expect(last(sent)).toEqual({ confirm: true, other_server_off: false })
})

test('a second server has to be switched off first', async ({ page }) => {
  const s = server([
    ahead(5, 'Family', { moved: true, plan: plan({ files_new: 4, bytes_new: 1_000 }), blockers: [{ code: 'bucket_still_changing', message: 'the bucket changed' }] }),
  ])
  const { sent, panel } = await open(page, s)
  await expect(page.getByTestId('restored-server-second')).toContainText('Another server is running')
  await shot(page, '02-second-server')
  await panel.getByLabel('The other server is switched off.').check()
  await page.getByTestId('restored-server-start').click()
  await expect(panel).toContainText('Nothing waits for an answer any more.')
  expect(last(sent)).toEqual({ confirm: true, other_server_off: true })
})

test('a vault that can’t start is left out, with its reason', async ({ page }) => {
  const s = server(
    [
      ahead(5, 'Family', { plan: plan({ files_new: 2, bytes_new: 1_000 }) }),
      ahead(6, 'Scans', { plan: null, blockers: [{ code: 'manifest_key_missing', message: 'Its newest record is sealed with key version 3, which this server doesn’t have' }] }),
    ],
    [{ vault_id: 7, vault_name: 'Studio', message: 'The bucket did not answer' }],
  )
  const { panel } = await open(page, s)
  await expect(panel).toContainText('Scans is left out')
  await expect(panel).toContainText('Studio could not be asked')
  await shot(page, '03-left-out')
  await panel.getByLabel(/only server running with this database/).check()
  await page.getByTestId('restored-server-start').click()
  await expect(panel).toContainText('Scans is left out')
  await expect(panel).not.toContainText('Family')
})

test('another server that shows up changes the question, and the old tick doesn’t answer it', async ({ page }) => {
  const s = server([ahead(5, 'Family', { plan: plan({ files_new: 2, bytes_new: 1_000 }) })])
  s.state.shows = true
  const { panel } = await open(page, s)
  await panel.getByLabel(/only server running with this database/).check()
  await page.getByTestId('restored-server-start').click()
  await expect(page.getByTestId('restored-server-second')).toContainText('Another server is running')
  await expect(panel.getByLabel('The other server is switched off.')).not.toBeChecked()
  await expect(page.getByTestId('restored-server-start')).toBeDisabled()
})
