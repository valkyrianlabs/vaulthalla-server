import { expect, test, type Locator, type Page } from '@playwright/test'
import { NOW, OFFLINE, reply, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'
import { HOME, VPS, atVps, servers, standing, thisServer, vps } from './helpers/through'

// Proxy Mirror (#671, design/sharing/proxy-mirror.md): links and gifts of one server at the address of a linked one, against scripted
// answers. Needs no daemon (VAULTHALLA_E2E_OFFLINE=1). VAULTHALLA_E2E_SHOTS=<directory> saves the screens there at desktop and phone
// width.

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const show = async (page: Page, name: string, of?: string, see?: Locator) => {
  const dir = process.env.VAULTHALLA_E2E_SHOTS
  if (!dir) return
  for (const [size, width] of [['desktop', 1280], ['phone', 390]] as const) {
    await page.setViewportSize({ width, height: 900 })
    await see?.scrollIntoViewIfNeeded()
    await (of ? page.locator(of) : page).screenshot({ path: `${dir}/proxy-mirror-${name}-${size}.png` })
  }
  await page.setViewportSize({ width: 1280, height: 900 })
}

const last = (sent: Frame[], command: string) => sent.filter(f => f.command === command).at(-1)?.payload
const HOME_ADDRESS = 'https://home.example.com'

const checked = (frame: Frame) => {
  const address = frame.payload?.address as string | null
  if (!address) return { data: { state: 'no_address', origin: null, message: 'This server has no public address yet.' } }
  return { data: { state: 'opens', origin: address, message: `Checked just now: links open at ${new URL(address).host}.` } }
}

const peer = (over: Record<string, unknown> = {}) => ({
  id: 3, node_id: VPS, name: 'vps', spki_sha256: '9c1d'.repeat(16), endpoints: [{ host: 'vps.example.com', port: 36972 }], revoked: false, api_only: false, linked_at: NOW - 86_400, compared_by: 'code',
  product_version: '1.44.0', health: { connected: true, since: NOW - 3600, dialed_by: 'this_server', rtt_ms: 9, peer_version: '1.44.0', protocol_compatible: true, features: ['proxy_mirror'] },
  proxy_mirror: { serve: null, allow: null, peer_serves: null, peer_allows: null, addresses: [], asks: [] }, ...over,
})

test('Share through, in the dialog of a link', async ({ page }) => {
  await scriptWs(page, c => !c.startsWith('auth.'), frame => {
    switch (frame.command) {
      case 'storage.vault.list': return { data: { vaults: [{ id: 4, name: 'Projects', slug: 'projects', type: 'local', is_active: true, owner_id: 7, mount_point: 'projects', allow_fs_write: true, quota: 0, created_at: NOW }] } }
      case 'fs.dir.list': return { data: { vault: 'Projects', path: '/', entry: null, files: frame.payload?.path === '/' ? [{ id: 30, path: '/Concert.zip', name: 'Concert.zip', type: 'file', size_bytes: 2_000_000_000, mime_type: 'application/zip', updated_at: NOW }] : [] } }
      case 'roles.vault.list': return { data: { roles: [{ id: 3, name: 'share_download_only', permissions: [] }] } }
      case 'share.link.list': return { data: { shares: [] } }
      case 'share.through.options': return servers(thisServer(), vps(), vps({ node_id: 'n-attic', peer: 4, name: 'attic', addresses: ['https://attic.example.com'], problem: 'away', message: '' }))
      case 'share.address.check': return checked(frame)
    }
  }, { superAdmin: true })
  await page.goto('/files/4')
  await page.getByText('Concert.zip', { exact: true }).click({ button: 'right' })
  await page.getByRole('menuitem', { name: 'Share link…' }).click()
  const menu = page.getByLabel('Share through')
  await expect(menu.locator('option:checked')).toHaveText('files.example.com')
  await expect(page.getByText('Checked just now')).toBeVisible()
  // The browser draws an open menu outside the page, so the picture has it as a list.
  if (process.env.VAULTHALLA_E2E_SHOTS) {
    await menu.evaluate((el: HTMLSelectElement) => {
      el.size = 7
      el.style.height = 'auto'
    })
  }
  await show(page, 'dropdown', undefined, menu)
})

test('the switches of a pair, and the question at the other end', async ({ page }) => {
  let mirror = { serve: null as boolean | null, allow: true as boolean | null, peer_serves: true as boolean | null, peer_allows: null as boolean | null, addresses: ['https://files.example.com', 'https://files.example.org'], asks: [] as string[] }
  const sent = await scriptWs(page, c => c.startsWith('peer.') || c.startsWith('share.'), frame => {
    if (frame.command === 'peer.list') return { data: { peers: [peer({ proxy_mirror: mirror })] } }
    if (frame.command === 'peer.proxy.set') return { data: { peer: peer() } }
    if (frame.command === 'share.through.options') return servers(thisServer({ addresses: [HOME_ADDRESS] }))
  }, { superAdmin: true })
  await page.goto('/linked-servers')
  await page.getByRole('button', { name: /^Show more about/ }).click()
  await page.getByRole('button', { name: 'Proxy Mirror on' }).click()
  await expect(page.getByText('It hands them out at files.example.com and files.example.org.')).toBeVisible()
  await page.getByLabel('Speed limit').fill('5')
  await page.getByLabel('Unit').selectOption('MB')
  await show(page, 'switches')
  await page.getByRole('button', { name: 'Save', exact: true }).click()
  await expect.poll(() => last(sent, 'peer.proxy.set')).toEqual({ peer: '3', speed: 5_000_000 })
  mirror = { ...mirror, allow: null, asks: ['allow'] }
  await page.goto('/linked-servers')
  await expect(page.getByTestId('proxy-asks-allow')).toBeVisible()
  await show(page, 'request')
})

test('an admin is told anywhere in the console that another server asks', async ({ page }) => {
  let push: (command: string, data: unknown) => void = () => undefined
  await scriptWs(page, c => c.startsWith('peer.') || c.startsWith('share.'), frame => (frame.command === 'share.link.list' ? { data: { shares: [] } } : undefined), {
    superAdmin: true,
    onSocket: p => (push = p),
  })
  await page.goto('/shares')
  await expect(page.getByText('No share links yet.')).toBeVisible()
  await expect(async () => {
    push('peer.proxy.asked', { peer: 3, name: 'vps', asks: ['allow'] })
    await expect(page.getByText('vps offers to hand out this server’s links').first()).toBeVisible({ timeout: 1000 })
  }).toPass()
})

test('public addresses are added by hand, checked, and put in order', async ({ page }) => {
  const sharing = { enabled: true, enable_anonymous: true, enable_email_validated: true, public_urls: ['https://files.example.com'] }
  const sent = await scriptWs(page, c => c.startsWith('settings.') || c.startsWith('share.'), frame => {
    if (frame.command === 'settings.get') return { data: { settings: { sharing } } }
    if (frame.command === 'settings.update') return { data: { settings: { sharing: { ...sharing, ...(frame.payload?.sharing as object) } } } }
    if (frame.command === 'share.address.check') return checked(frame)
    if (frame.command === 'share.address.suggestions') return { data: { addresses: ['https://vault.example.com'] } }
  }, { superAdmin: true })
  await page.goto('/settings#public_addresses')
  const section = page.locator('#public_addresses')
  await expect(section.getByText('Checked just now: links open at files.example.com.')).toBeVisible()
  await section.getByLabel('Public addresses', { exact: true }).last().fill('http://files.example.org')
  await section.getByRole('button', { name: 'Add' }).click()
  await expect(section.getByText('Use an address like https://files.example.com')).toBeVisible()
  await section.getByPlaceholder('https://files.example.com').fill('Files.example.org/')
  await section.getByRole('button', { name: 'Add' }).click()
  await expect(section.getByText('Checked just now: links open at files.example.org.')).toBeVisible()
  await section.getByRole('button', { name: 'https://vault.example.com' }).click()
  await show(page, 'addresses', '#public_addresses')
  await section.getByRole('button', { name: 'Remove https://vault.example.com' }).click()
  await section.getByRole('button', { name: 'Put first' }).click()
  await page.getByRole('button', { name: /^Save/ }).first().click()
  await expect.poll(() => JSON.stringify(last(sent, 'settings.update'))).toContain('"public_urls":["https://files.example.org","https://files.example.com"]')
})

// ---- what goes through this server for linked ones

const through = (n: number, over: Record<string, unknown> = {}) => ({
  id: `5a1f3c62-8f4b-4b1d-9f27-0c6f2b7a9d${String(n).padStart(2, '0')}`, kind: 'download', name: 'Concert.zip', address: 'https://files.example.com', expires_at: NOW + 14 * 86_400, used_at: NOW - 5400,
  running: 0, stopped_at: null, stopped_by: null, period_bytes: 0, month_bytes: 0, ...over,
})
const overview = (links: object[], over: Record<string, unknown> = {}) => ({
  period: '1d', own: { period_bytes: 1_240_000_000, month_bytes: 31_000_000_000 },
  servers: [{ peer: 3, node_id: HOME, name: 'home', connected: true, serving: true, answered: true, running: 1, links, period_bytes: 64_200_000_000, month_bytes: 318_000_000_000, ...over }],
})

test('an admin of the public server sees what goes through it, and stops it', async ({ page }) => {
  let links = [
    through(1, { running: 1, period_bytes: 41_000_000_000, month_bytes: 212_000_000_000 }),
    through(2, { kind: 'access', name: 'Summer 1999', used_at: NOW - 86_400, period_bytes: 0, month_bytes: 18_500_000_000 }),
    through(3, { kind: 'upload', name: 'For the family album', expires_at: null, used_at: null }),
    through(4, { kind: 'package', name: 'Christmas 1999', address: 'https://files.example.org', period_bytes: 23_200_000_000, month_bytes: 87_500_000_000 }),
  ]
  const sent = await scriptWs(page, c => c.startsWith('peer.') || c.startsWith('share.') || c.startsWith('package.'), frame => {
    if (frame.command === 'peer.list') return { data: { peers: [peer({ node_id: HOME, name: 'home', proxy_mirror: { serve: true, allow: null, peer_serves: null, peer_allows: true, addresses: [], asks: [], speed: null } })] } }
    if (frame.command === 'share.through.options') return servers(thisServer())
    if (frame.command === 'share.link.list') return { data: { shares: [] } }
    if (frame.command === 'package.list') return { data: { packages: [] } }
    if (frame.command === 'peer.proxy.list') return { data: overview(links) }
    if (frame.command === 'peer.proxy.stop') {
      links = links.map(l => (l.id === frame.payload?.link_id ? { ...l, running: 0, stopped_at: (frame.payload?.stopped ? NOW - 20 : null) as never, stopped_by: 'cora' as never } : l))
      return { data: { stopped: frame.payload?.stopped } }
    }
    if (frame.command === 'peer.proxy.set') return { data: { peer: peer() } }
  }, { superAdmin: true })
  await page.goto('/linked-servers')
  const section = page.getByTestId('shared-through')
  await expect(section.getByText('Concert.zip')).toBeVisible()
  await expect(section.getByText('4 open · 1 running · 64.2 GB today, 318 GB in 30 days')).toBeVisible()
  await show(page, 'through', undefined, section)
  await section.getByRole('button', { name: 'Stop Concert.zip' }).click()
  await page.getByRole('button', { name: 'Stop it' }).click()
  await expect(section.getByText('Stopped here').filter({ visible: true })).toBeVisible()
  expect(last(sent, 'peer.proxy.stop')).toEqual({ server: HOME, link_id: through(1).id, stopped: true })
  await show(page, 'through-stopped', undefined, section)
  await section.getByRole('button', { name: 'Allow', exact: true }).click()
  await expect.poll(() => last(sent, 'peer.proxy.stop')?.stopped).toBe(false)

  // Links and gifts apart, below this server's own.
  await page.goto('/shares')
  await expect(section.getByText('Summer 1999')).toBeVisible()
  await expect(section.getByText('Christmas 1999')).toHaveCount(0)
  await page.goto('/gifts')
  await expect(section.getByText('Christmas 1999')).toBeVisible()
  await expect(section.getByText('Summer 1999')).toHaveCount(0)
  await show(page, 'through-gifts', undefined, section)
  await section.getByRole('button', { name: 'Stop all' }).click()
  await page.getByRole('alertdialog').or(page.getByRole('dialog')).getByRole('button', { name: 'Stop all' }).click()
  await expect.poll(() => last(sent, 'peer.proxy.set')).toEqual({ peer: HOME, serve: false })
})

test('without a server to hand out for, and for others, there is no such list', async ({ page }) => {
  const sent = await scriptWs(page, c => c.startsWith('peer.') || c.startsWith('share.'), frame => (frame.command === 'share.link.list' ? { data: { shares: [] } } : undefined), { superAdmin: false })
  await page.goto('/shares')
  await expect(page.getByText('No share links yet.')).toBeVisible()
  await expect(page.getByTestId('shared-through')).toHaveCount(0)
  expect(sent.some(f => f.command === 'peer.proxy.list')).toBe(false)
})

test('what is in the way of a link is said in the list', async ({ page }) => {
  const link = (over: Record<string, unknown>) => ({
    id: `s-${String(over.name)}`, vault_id: 4, root_entry_id: 10, root_path: `/${String(over.name)}`, target_type: 'file', link_type: 'download', access_mode: 'public', allowed_ops: ['metadata', 'download'], public_label: over.name,
    expires_at: '2099-01-31T12:00:00Z', access_count: 5, download_count: 3, upload_count: 0, max_downloads: null, recipients: [], vault_role_id: 3, ...over,
  })
  await scriptWs(page, c => c.startsWith('share.'), frame =>
    frame.command === 'share.link.list' ?
      { data: { shares: [
        link({ name: 'Concert.zip', through: atVps() }),
        link({ name: 'Plans.pdf', through: atVps({ address: 'https://old.example.com', problem: 'address_gone', message: 'old.example.com isn’t a public address of vps any more, so the link may not open. Move it to another address.' }) }),
        link({ name: 'Notes.txt', through: atVps({ problem: 'away', message: 'vps isn’t connected.' }) }),
        link({ name: 'Tickets.pdf', through: atVps({ problem: 'stopped', message: 'An admin of vps has ended this link there, so it doesn’t open. Let it open at another server, or ask them.' }) }),
        link({ name: 'Report.pdf', through: standing({ address: HOME_ADDRESS }) }),
      ] } }
    : undefined, { superAdmin: true })
  await page.goto('/shares')
  await expect(page.getByText('Opens at home.example.com', { exact: true })).toBeVisible()
  await expect(page.getByTitle(/isn’t a public address of vps any more/)).toHaveText('Old address')
  await expect(page.getByText('Not connected', { exact: true })).toBeVisible()
  await expect(page.getByTitle(/has ended this link there/)).toHaveText('Stopped by vps')
  await show(page, 'links')
})

// ---- the share page at a linked server: the files are at home, and it says so when they can't be had

const TOKEN = 'vhs_5a1f3c62-8f4b-4b1d-9f27-0c6f2b7a9d10_abcdefghjkmnpqrstvwxyz'
const shared = (over: Record<string, unknown> = {}) => ({
  id: 's-1', target_type: 'directory', link_type: 'access', access_mode: 'public', allowed_ops: ['metadata', 'list', 'preview', 'download'],
  effective_allowed_ops: ['metadata', 'list', 'preview', 'download'], public_label: 'Summer 1999', root_path: '/Summer 1999', expires_at: null, metadata: {}, ...over,
})
const AWAY: Answer = { error: 'The files are on another server, and it can’t be reached at the moment. The link still works: try again in a little while.', code: 'proxy_away' }
const file = (id: number, name: string, size: number, mime: string) => ({ id, type: 'file', name, path: `/${name}`, size_bytes: size, mime_type: mime, updated_at: NOW - 86_400 * id })
const LISTING = {
  path: '/',
  entry: { id: 10, type: 'directory', name: 'Summer 1999', path: '/' },
  files: [{ id: 11, type: 'directory', name: 'Super 8', path: '/Super 8', file_count: 12, size_bytes: 41_000_000_000 }, file(12, 'at the lake.mkv', 18_400_000_000, 'video/x-matroska'), file(13, 'letters.pdf', 2_400_000, 'application/pdf'), file(14, 'songs.zip', 310_000_000, 'application/zip')],
}

const visit = async (page: Page, answers: (frame: Frame) => Answer | undefined) => {
  const frames: Frame[] = []
  await page.context().clearCookies()
  await page.routeWebSocket(url => url.pathname === '/ws/share', ws => {
    ws.onMessage(message => {
      const frame = JSON.parse(String(message)) as Frame
      frames.push(frame)
      ws.send(reply(frame, answers(frame) ?? { error: 'not scripted', code: 'invalid' }))
    })
  })
  await page.goto(`/share#${TOKEN}.${HOME}`)
  return frames
}
const opens = (over?: Record<string, unknown>): Answer => ({ data: { status: 'ready', session_id: 'a', session_token: 'b', share: shared(over) } })

test('a folder of a linked server is browsed on the same page, and never looks empty while it is away', async ({ page }) => {
  let away = false
  const frames = await visit(page, frame => (away ? AWAY : frame.command === 'share.session.open' ? opens() : frame.command === 'fs.list' ? { data: LISTING } : undefined))
  await expect(page.getByText('at the lake.mkv')).toBeVisible()
  expect(frames[0].payload).toEqual({ public_token: TOKEN, via: HOME })
  await show(page, 'browse')

  away = true
  await page.getByText('Super 8').dblclick()
  await expect(page.getByText('it can’t be reached at the moment')).toBeVisible()
  await expect(page.getByText(/empty|nothing here|expired|revoked/i)).toHaveCount(0)
  await expect(page).toHaveURL(new RegExp(`#${TOKEN}\\.${HOME}/Super%208$`))
  away = false
  await page.getByRole('button', { name: /try again|retry/i }).click()
  await expect(page.getByText('at the lake.mkv')).toBeVisible()
})

test('a link whose server is away says that it still works', async ({ page }) => {
  let away = true
  await visit(page, frame => (away ? AWAY : frame.command === 'share.session.open' ? opens() : frame.command === 'fs.list' ? { data: LISTING } : undefined))
  await expect(page.getByText('Not available right now')).toBeVisible()
  await expect(page.getByText('Your link still works')).toBeVisible()
  await show(page, 'away')
  away = false
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByText('at the lake.mkv')).toBeVisible()
})

test('files are sent into a folder of a linked server', async ({ page }) => {
  await visit(page, frame => (frame.command === 'share.session.open' ? opens({ link_type: 'upload', allowed_ops: ['upload'], effective_allowed_ops: ['upload'], public_label: 'For the family album' }) : undefined))
  await expect(page.getByRole('heading', { name: 'Send files' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Choose files' })).toBeVisible()
  await show(page, 'upload')
})
