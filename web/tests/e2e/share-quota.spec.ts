import { expect, test, type Locator, type Page } from '@playwright/test'
import { NOW, OFFLINE, reply, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'
import { HOME, atVps, servers, thisServer, vps } from './helpers/through'

// The quota for links at a server that hands out others' (Proxy Mirror, #671, design/sharing/proxy-mirror.md "The quota"): what a visitor, the
// sender and that server's admins see of it, against scripted answers. Needs no daemon (VAULTHALLA_E2E_OFFLINE=1).
// VAULTHALLA_E2E_SHOTS=<directory> saves the screens there at desktop and phone width.

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const show = async (page: Page, name: string, see?: Locator) => {
  const dir = process.env.VAULTHALLA_E2E_SHOTS
  if (!dir) return
  for (const [size, width] of [['desktop', 1280], ['phone', 390]] as const) {
    await page.setViewportSize({ width, height: 900 })
    await see?.scrollIntoViewIfNeeded()
    await page.waitForTimeout(400)
    await page.screenshot({ path: `${dir}/share-quota-${name}-${size}.png` })
  }
  await page.setViewportSize({ width: 1280, height: 900 })
}

const TB = 1e12, GB = 1e9
const ROOM = NOW + 3 * 3600
const quota = (over: Record<string, unknown> = {}) =>
  Object.entries({ needs: 677 * GB, left: 412 * GB, volume: 3 * TB, period: '1d', reference: '7F3K-92QD', room: ROOM, ...over })
    .filter(([, value]) => value !== null)
    .map(([name, value]) => `${name}=${value}`)
    .join('; ')
// Uploads have a shape of their own for a refusal; the message is the whole story in text.
const TOLD = 'Share quota reached on files.example.com.'
const refused = (over?: Record<string, unknown>) => ({ status: 503, headers: { 'x-vaulthalla-quota': quota(over), 'retry-after': '10800', 'content-type': 'application/json' }, body: JSON.stringify(over?.upload ? { error: { code: 'share_quota', message: TOLD } } : { error: TOLD, code: 'share_quota' }) })

const TOKEN = 'vhs_5a1f3c62-8f4b-4b1d-9f27-0c6f2b7a9d10_abcdefghjkmnpqrstvwxyz'
const shared = (over: Record<string, unknown> = {}) => ({
  id: 's-1', target_type: 'file', link_type: 'download', access_mode: 'public', allowed_ops: ['metadata', 'download'], effective_allowed_ops: ['metadata', 'download'],
  public_label: 'Films of 1999.zip', root_path: '/Films of 1999.zip', expires_at: null, metadata: {}, ...over,
})
const file = (id: number, name: string, size: number, mime: string) => ({ id, type: 'file', name, path: `/${name}`, size_bytes: size, mime_type: mime, updated_at: NOW - 86_400 * id })
const LISTING = { path: '/', entry: { id: 10, type: 'directory', name: 'Summer 1999', path: '/' }, files: [file(12, 'at the lake.mkv', 677 * GB, 'video/x-matroska'), file(13, 'letters.pdf', 2_400_000, 'application/pdf')] }
const FOLDER = { target_type: 'directory', link_type: 'access', allowed_ops: ['metadata', 'list', 'preview', 'download'], effective_allowed_ops: ['metadata', 'list', 'preview', 'download'], public_label: 'Summer 1999', root_path: '/Summer 1999' }

const visit = async (page: Page, path: string, answers: (frame: Frame) => Answer | undefined) => {
  await page.context().clearCookies()
  await page.routeWebSocket(url => url.pathname === '/ws/share', ws => {
    ws.onMessage(message => {
      const frame = JSON.parse(String(message)) as Frame
      ws.send(reply(frame, answers(frame) ?? { error: 'not scripted', code: 'invalid' }))
    })
  })
  await page.goto(path)
}
const opens = (over?: Record<string, unknown>) => (frame: Frame): Answer | undefined =>
  frame.command === 'share.session.open' ? { data: { status: 'ready', session_id: 'a', session_token: 'b', share: shared(over) } }
  : frame.command === 'fs.list' ? { data: { ...LISTING, ...(over ? {} : { files: [file(11, 'Films of 1999.zip', 677 * GB, 'application/zip')] }) } }
  : undefined

test('a download that has no room says all of it instead of a button', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']).catch(() => undefined)
  let full = true
  const asked: string[] = []
  await page.route(url => url.pathname.startsWith('/download'), route => {
    asked.push(route.request().method())
    return route.fulfill(full ? refused() : { status: 200, headers: { 'content-length': '677000000000' }, body: '' })
  })
  await visit(page, `/share#${TOKEN}.${HOME}`, opens())
  const error = page.getByTestId('quota-error')
  await expect(error.getByRole('heading')).toHaveText('This download can’t start: the server’s share quota is used up')
  const { host } = new URL(page.url())
  await expect(error).toContainText(`It needs 677 GB. ${host} has 412 GB left of 3 TB per day.`)
  await expect(error).toContainText('There should be room from about')
  await expect(page.getByTestId('quota-admin')).toHaveText(
    `Share quota reached on ${host}. Download of 677 GB refused, 412 GB of 3 TB (1 day) left.\nSetting: sharing.max_share_bandwidth_volume. Reference: 7F3K-92QD`)
  await expect(page.getByRole('button', { name: 'Download' })).toHaveCount(0)
  await show(page, 'page')
  await error.getByRole('button', { name: 'Copy' }).click()
  if (await page.evaluate(() => window.isSecureContext)) {
    await expect(error.getByRole('button', { name: 'Copied' })).toBeVisible()
    await expect(error.getByRole('button', { name: 'Copied' }).locator('svg')).toHaveCSS('animation-name', 'mark-in')
    expect(await page.evaluate(() => navigator.clipboard.readText())).toContain('Reference: 7F3K-92QD')
  }
  expect(asked.every(method => method === 'HEAD')).toBe(true)
  full = false
  await error.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByRole('button', { name: 'Download' })).toBeVisible()
})

// A link that is just the download has no page of its own: the server sends a browser to the link's (Content.cpp, sayQuota).
test('a browser at the bare address of a download is told on the page of the link', async ({ page }) => {
  await page.route(url => url.pathname === '/download/link', route =>
    route.fulfill(route.request().method() === 'HEAD' ? refused() : { status: 303, headers: { location: `/share#${TOKEN}.${HOME}` } }))
  await visit(page, `/download/link?t=${TOKEN}&via=${HOME}`, opens())
  await expect(page).toHaveURL(new RegExp(`/share#${TOKEN}\\.${HOME}$`))
  await expect(page.getByTestId('quota-error')).toContainText('It needs 677 GB.')
  await show(page, 'direct')
})

test('one that is bigger than the whole quota names no time', async ({ page }) => {
  await page.route(url => url.pathname.startsWith('/download'), route => route.fulfill(refused({ needs: 4 * TB, left: 3 * TB, period: '1w', room: null })))
  await visit(page, `/share#${TOKEN}.${HOME}`, opens())
  const error = page.getByTestId('quota-error')
  await expect(error.getByRole('heading')).toHaveText('This download is bigger than the server’s share quota')
  await expect(error).toContainText('3 TB left of 3 TB per week')
  await expect(error).toContainText('it can never start')
  await expect(error).not.toContainText('There should be room')
  await show(page, 'never')
})

test('a gift says it before anybody presses the button', async ({ page }) => {
  await page.route(url => url.pathname === '/download/package', route => route.fulfill(refused()))
  await visit(page, `/gift#${TOKEN}.${HOME}`, () => ({
    data: { status: 'ready', package: {
      name: 'Films from the old tapes', recipient: 'Alex', sender: 'Sam', message: '', until: '2099-01-31T12:00:00Z', items: [{ name: 'Films', type: 'directory', files: 2, size_bytes: 677 * GB }],
      files: 2, size_bytes: 677 * GB, filename: 'Films.zip', download_path: `/download/package?via=${HOME}&t=${TOKEN}`,
    } },
  }))
  await expect(page.getByTestId('quota-error')).toContainText('It needs 677 GB.')
  await expect(page.getByRole('link', { name: 'Download' })).toHaveCount(0)
  await show(page, 'gift')
})

test('one file of a folder is refused, and the folder stays open', async ({ page }) => {
  await page.route(url => url.pathname.startsWith('/download'), route => route.fulfill(refused()))
  await visit(page, `/share#${TOKEN}.${HOME}`, opens(FOLDER))
  await page.getByText('at the lake.mkv').click({ button: 'right' })
  await page.getByRole('menuitem', { name: 'Download' }).click()
  const error = page.getByRole('dialog').filter({ hasText: 'share quota is used up' })
  await expect(error).toContainText('412 GB left of 3 TB per day')
  await show(page, 'folder')
  await error.getByRole('button', { name: 'Close' }).last().click()
  await expect(error).toHaveCount(0)
  await expect(page.getByText('letters.pdf')).toBeVisible()
})

test('an upload is refused as a whole, and not tried again and again', async ({ page }) => {
  let tries = 0
  await page.route(url => url.pathname.startsWith('/upload'), route => {
    tries++
    return route.fulfill(refused({ upload: 1, needs: 500 * GB }))
  })
  await visit(page, `/share#${TOKEN}.${HOME}`, opens({ target_type: 'directory', link_type: 'upload', allowed_ops: ['upload'], effective_allowed_ops: ['upload'], public_label: 'For the family album' }))
  await page.locator('input[type=file]').setInputFiles({ name: 'film.bin', mimeType: 'application/octet-stream', buffer: Buffer.alloc(20_000_000, 7) })
  const error = page.getByRole('dialog').filter({ hasText: 'share quota is used up' })
  await expect(error).toContainText('This upload can’t start')
  await expect(error).toContainText('Upload of 500 GB refused')
  await page.waitForTimeout(2500)
  expect(tries).toBe(1)
  await show(page, 'upload')
})

// ---- whoever sends it

const vault = { id: 4, name: 'Projects', slug: 'projects', type: 'local', is_active: true, owner_id: 7, mount_point: 'projects', allow_fs_write: true, quota: 0, created_at: NOW }

test('Share through warns before something is given to a server that has no room for it', async ({ page }) => {
  let left = 412 * GB
  await scriptWs(page, c => !c.startsWith('auth.'), frame => {
    switch (frame.command) {
      case 'storage.vault.list': return { data: { vaults: [vault] } }
      case 'fs.dir.list': return { data: { vault: 'Projects', path: '/', entry: null, files: [{ id: 30, path: '/Films.zip', name: 'Films.zip', type: 'file', size_bytes: 677 * GB, mime_type: 'application/zip', updated_at: NOW }] } }
      case 'roles.vault.list': return { data: { roles: [{ id: 3, name: 'share_download_only', permissions: [] }] } }
      case 'share.link.list': return { data: { shares: [] } }
      case 'share.through.options': return servers(thisServer({ addresses: ['https://home.example.com'] }), vps())
      case 'share.address.check': return { data: { state: 'opens', origin: null, message: 'Checked just now.' } }
      case 'share.through.room': return { data: { quota: { volume: left ? 3 * TB : 500 * GB, left, period: '1d' } } }
    }
  }, { superAdmin: true })
  const open = async () => {
    await page.goto('/files/4')
    await page.getByText('Films.zip', { exact: true }).click({ button: 'right' })
    await page.getByRole('menuitem', { name: 'Share link…' }).click()
  }
  await open()
  const menu = page.getByLabel('Share through')
  await expect(page.getByTestId('room-check')).toHaveCount(0)
  await menu.selectOption({ label: 'files.example.com' })
  const warning = page.getByTestId('room-check')
  await expect(warning).toHaveText('vps has 412 GB of 3 TB per day left for links now, and this is 677 GB. Downloads are refused there until there is room again.')
  await show(page, 'warning', menu)
  left = 0
  await open()
  await menu.selectOption({ label: 'files.example.com' })
  await expect(warning).toContainText('Nobody can download this through vps: it is 677 GB, and the quota there is 500 GB per day.')
})

test('a refused download is said on the link, and at once', async ({ page }) => {
  let push: (command: string, data: unknown) => void = () => undefined
  const why = { at: NOW - 60, upload: false, needs: 677 * GB, left: 412 * GB, volume: 3 * TB, period: '1d', room: ROOM, reference: '7F3K-92QD' }
  const link = {
    id: 's-1', vault_id: 4, root_entry_id: 10, root_path: '/Films.zip', target_type: 'file', link_type: 'download', access_mode: 'public', allowed_ops: ['metadata', 'download'], public_label: 'Films.zip',
    expires_at: '2099-01-31T12:00:00Z', access_count: 5, download_count: 0, upload_count: 0, max_downloads: null, recipients: [], vault_role_id: 3, through: atVps(),
    transfers: { running: 0, interrupted: 0, complete: 0, latest: null, refused: why },
  }
  await scriptWs(page, c => c.startsWith('share.') || c === 'meta.hello', frame => {
    if (frame.command === 'meta.hello') return { data: { protocol: { version: 1, min: 1, max: 1 }, capabilities: ['share.transfers'], commands: [], contract: {}, console_url: null } }
    if (frame.command === 'share.transfer.notices') return { data: { notices: [], now: NOW } }
    if (frame.command === 'share.link.list') return { data: { shares: [link] } }
  }, { superAdmin: true, onSocket: p => (push = p) })
  await page.goto('/shares')
  const line = page.getByTestId('refused-line')
  await expect(line).toContainText('A download was refused at vps. It needed 677 GB, and the share quota there had 412 GB of 3 TB per day left. There is room from about')
  await expect(line).toContainText('Reference: 7F3K-92QD')
  await show(page, 'link')
  await expect(async () => {
    push('share.download.refused', { share_id: 's-1', share_name: 'Films.zip', package: false, vault_id: 4, server: 'vps', refused: why })
    await expect(page.getByText('“Films.zip”: a download was refused at vps').first()).toBeVisible({ timeout: 1000 })
  }).toPass()
})

// ---- the public server's admins

test('the quota is switched on in the settings, and its standing is in the list', async ({ page }) => {
  let push: (command: string, data: unknown) => void = () => undefined
  const sharing = { enabled: true, enable_anonymous: true, enable_email_validated: true, public_urls: [], enable_max_share_bandwidth: false, max_share_bandwidth_period: '1d', max_share_bandwidth_volume_bytes: 3 * TB }
  const sent = await scriptWs(page, c => /^(settings|share|peer)\./.test(c), frame => {
    if (frame.command === 'settings.get') return { data: { settings: { sharing } } }
    if (frame.command === 'settings.update') return { data: { settings: { sharing: { ...sharing, ...(frame.payload?.sharing as object) } } } }
    if (frame.command === 'share.address.suggestions') return { data: { addresses: [] } }
    if (frame.command === 'share.through.options') return servers(thisServer())
    if (frame.command === 'peer.list') return { data: { peers: [] } }
    if (frame.command === 'peer.proxy.list')
      return { data: {
        period: '1d', quota: { volume: 3 * TB, used: 2.41 * TB, reserved: 178 * GB, left: 412 * GB }, own: { period_bytes: 1_240_000_000, month_bytes: 31_000_000_000 },
        servers: [{ peer: 3, node_id: HOME, name: 'home', connected: true, serving: true, answered: true, running: 1, period_bytes: 2.4 * TB, month_bytes: 6.1 * TB, links: [
          { id: '5a1f3c62-8f4b-4b1d-9f27-0c6f2b7a9d01', kind: 'package', name: 'Films from the old tapes', address: 'https://files.example.com', expires_at: NOW + 14 * 86_400, used_at: NOW - 40, running: 1, stopped_at: null, stopped_by: null, period_bytes: 2.4 * TB, month_bytes: 6.1 * TB },
        ] }],
      } }
  }, { superAdmin: true, onSocket: p => (push = p) })
  await page.goto('/settings#sharing')
  const section = page.locator('#sharing')
  await section.getByRole('switch', { name: /Quota for links of linked servers/ }).click()
  await section.getByLabel('At most').fill('1.5')
  await section.getByLabel('In', { exact: true }).selectOption('1w')
  await show(page, 'settings', section.getByLabel('At most'))
  await page.getByRole('button', { name: /^Save/ }).first().click()
  await expect.poll(() => (sent.filter(f => f.command === 'settings.update').at(-1)?.payload as { sharing?: object } | undefined)?.sharing)
    .toMatchObject({ enable_max_share_bandwidth: true, max_share_bandwidth_volume_bytes: 1.5 * TB, max_share_bandwidth_period: '1w' })

  await page.goto('/linked-servers')
  const standing = page.getByTestId('share-quota')
  await expect(standing).toContainText('412 GB left of 3 TB per day')
  await expect(standing).toContainText('2.41 TB went through, 178 GB kept for what is under way.')
  await show(page, 'standing', page.getByTestId('shared-through'))
  await expect(async () => {
    push('share.quota.noticed', { kind: 'refused', peer: 3, server: 'home', link_id: 's-1', upload: false, needs: 677 * GB, left: 412 * GB, volume: 3 * TB, period: '1d', room: ROOM, reference: '7F3K-92QD' })
    await expect(page.getByText('A download through this server was refused.').first()).toBeVisible({ timeout: 1000 })
  }).toPass()
})
