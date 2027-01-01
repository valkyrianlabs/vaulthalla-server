import { expect, test, type Page } from '@playwright/test'
import { NOW, OFFLINE, reply, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// What became of downloads through links and gifts (#673, design/sharing/transfers.md), against scripted answers. Needs no
// daemon (VAULTHALLA_E2E_OFFLINE=1).

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const GB = 2 ** 30
const VAULT = { id: 4, name: 'Family', slug: 'family', type: 'local', is_active: true, owner_id: 7, mount_point: 'family', allow_fs_write: true, quota: 0, created_at: NOW }
const AGENT = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605 (KHTML, like Gecko) Version/18.2 Safari/605'

const transfer = (over: Record<string, unknown> = {}) => ({
  id: 7, share_id: 's-1', name: 'Films.zip', email: 'alex@example.com', user_agent: AGENT, size_bytes: 310 * GB, sent_bytes: 130.5 * GB, speed: 18 * 2 ** 20, state: 'running',
  reason: null, resumes: 1, started_at: NOW - 7200, moved_at: NOW, ended_at: null, ...over,
})
const link = (over: Record<string, unknown> = {}) => ({
  id: 's-1', vault_id: 4, root_entry_id: 10, root_path: '/Films', target_type: 'directory', link_type: 'download', access_mode: 'email_validated',
  allowed_ops: ['metadata', 'list', 'download'], name: 'Films', public_label: 'Films', expires_at: '2099-01-31T12:00:00Z', access_count: 5, download_count: 3, upload_count: 0,
  max_downloads: null, recipients: [{ email: 'alex@example.com', vault_role_id: 3 }], vault_role_id: 3, notify: true, through: { node_id: null, name: 'home', address: null, problem: null, message: null },
  transfers: { running: 1, interrupted: 1, complete: 0, latest: transfer() }, ...over,
})
const last = (sent: Frame[], command: string) => sent.filter(f => f.command === command).at(-1)?.payload

test('a list of links says how far the latest download is, and all of them are one press away', async ({ page }) => {
  const sent = await scriptWs(page, c => !c.startsWith('auth.'), frame => {
    switch (frame.command) {
      case 'storage.vault.list': return { data: { vaults: [VAULT] } }
      case 'share.link.list': return { data: { shares: [link()] } }
      case 'share.link.update': return { data: { share: link() } }
      case 'roles.vault.list': return { data: { roles: [{ id: 3, name: 'share_download_only', permissions: [] }] } }
      case 'package.options': return { data: { email: { available: true, reason: null } } }
      case 'share.transfer.list': return { data: { notify: true, transfers: [
        transfer(),
        transfer({ id: 6, email: null, state: 'interrupted', speed: null, sent_bytes: 3 * GB, reason: 'server_stopped', ended_at: NOW - 86_400, resumes: 0 }),
      ] } }
    }
  }, { superAdmin: true })
  await page.goto('/shares')
  const line = page.getByTestId('transfer-line')
  await expect(line).toContainText('Downloading 42% of')
  await expect(line).toContainText('and 1 more')
  await line.click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByText('alex@example.com')).toBeVisible()
  await expect(dialog.getByRole('progressbar', { name: 'Sent to alex@example.com' })).toHaveAttribute('aria-valuenow', '42')
  await expect(dialog.getByText('Somebody with Safari on macOS')).toBeVisible()
  await expect(dialog.getByText('This server was stopped or restarted.')).toBeVisible()
  await expect(dialog.getByText('went on once')).toBeVisible()
  expect(last(sent, 'share.transfer.list')).toEqual({ share_id: 's-1' })
  await page.keyboard.press('Escape')

  await page.getByRole('button', { name: 'Link actions' }).click()
  await page.getByRole('menuitem', { name: 'Change…' }).click()
  await page.getByLabel('Tell me when it was downloaded').uncheck()
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByText('Link changed')).toBeVisible()
  expect(last(sent, 'share.link.update')).toMatchObject({ id: 's-1', notify: false })
})

test('whoever sent it is told, as it happens and after a while away', async ({ page }) => {
  let push: ((command: string, data: unknown) => void) | undefined
  const notice = (over: Record<string, unknown>) => ({ id: 7, kind: 'complete', at: NOW, share_id: 's-1', share_name: 'Films', package: false, vault_id: 4, transfer: transfer({ state: 'complete' }), ...over })
  const sent = await scriptWs(page, c => !c.startsWith('auth.'), frame => {
    switch (frame.command) {
      case 'meta.hello': return { data: { protocol: { version: 1, min: 1, max: 1 }, capabilities: ['share.transfers'], commands: [], contract: {}, console_url: null } }
      case 'storage.vault.list': return { data: { vaults: [VAULT] } }
      case 'share.link.list': return { data: { shares: [] } }
      case 'share.transfer.notices': return { data: { notices: [notice({ id: 6, kind: 'interrupted', share_name: 'Photos', transfer: transfer({ state: 'interrupted', email: null }) })], now: NOW } }
    }
  }, { superAdmin: true, onSocket: to => (push = to) })
  await page.addInitScript(at => localStorage.setItem('vh.transfers.seen', String(at)), NOW - 86_400)
  await page.goto('/shares')
  await expect(page.getByText('A download of “Photos” stopped')).toBeVisible()
  expect(last(sent, 'share.transfer.notices')).toMatchObject({ since: NOW - 86_400 })
  push?.('share.transfer.noticed', { notice: notice({}) })
  await expect(page.getByText('“Films” was downloaded')).toBeVisible()
  await expect(page.getByText('alex@example.com has all of it.')).toBeVisible()
})

test('the page of whoever gets it says what to do when it stops, and how large it should be', async ({ page }: { page: Page }) => {
  await page.context().clearCookies()
  const pack = {
    name: 'Films', recipient: '', sender: 'Cooper', message: '', until: null, items: [{ name: 'Films', type: 'directory', files: 2, size_bytes: 118 * GB }], files: 2, size_bytes: 118 * GB,
    filename: 'Films.zip', download_path: '/download/package?t=vhs_x',
  }
  await page.routeWebSocket(url => url.pathname === '/ws/share', ws => {
    ws.onMessage(message => ws.send(reply(JSON.parse(String(message)) as Frame, { data: { status: 'ready', package: pack } } satisfies Answer)))
  })
  const asked: string[] = []
  await page.route('**/download/package**', route => {
    asked.push(route.request().method())
    return route.fulfill({ status: 200, headers: { 'content-length': '126702234567' } })
  })
  await page.goto('/gift#vhs_x')
  await expect(page.getByRole('link', { name: 'Download' })).toBeVisible()
  expect(asked).toEqual([])
  await page.getByText('If it stops, and how to check it').click()
  await expect(page.getByText(/126[,.\s]702[,.\s]234[,.\s]567/)).toBeVisible()
  await expect(page.getByText('unzip -tq')).toBeVisible()
  expect(asked).toEqual(['HEAD'])
})
