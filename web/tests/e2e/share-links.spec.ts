import { expect, test, type Page } from '@playwright/test'
import { NOW, OFFLINE, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'
import { HOME, VPS, atVps, key, servers, standing, thisServer, vps } from './helpers/through'

// One dialog for every share link (#669, design/sharing/links.md), against scripted answers of share.link.*. Needs no daemon
// (VAULTHALLA_E2E_OFFLINE=1).

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const TOKEN = 'vhs_5a1f3c62-8f4b-4b1d-9f27-0c6f2b7a9d10_abcdefghjkmnpqrstvwxyz'
const VAULT = { id: 4, name: 'Family', slug: 'family', type: 'local', is_active: true, owner_id: 7, mount_point: 'family', allow_fs_write: true, quota: 0, created_at: NOW }
const FILES = [
  { id: 10, path: '/Films', name: 'Films', type: 'directory', size_bytes: 118, file_count: 3, subdirectory_count: 0, updated_at: NOW },
  { id: 30, path: '/notes.txt', name: 'notes.txt', type: 'file', size_bytes: 2000, mime_type: 'text/plain', updated_at: NOW },
]
const ROLES = ['implicit_deny', 'share_browse_download', 'share_download_only', 'share_upload_dropbox'].map((name, i) => ({ id: i + 1, name, permissions: [] }))
const link = (over: Record<string, unknown> = {}) => ({
  id: 's-1', vault_id: 4, root_entry_id: 10, root_path: '/Films', target_type: 'directory', link_type: 'access', access_mode: 'email_validated',
  allowed_ops: ['metadata', 'list', 'preview', 'download'], name: 'Films', public_label: 'Films', expires_at: '2099-01-31T12:00:00Z', access_count: 5, download_count: 3, upload_count: 0,
  max_downloads: null, recipients: [{ email: 'alex@example.com', vault_role_id: 2 }, { email: 'sam@example.com', vault_role_id: 2 }], vault_role_id: 2, ...over,
  through: over.through && 'name' in (over.through as object) ? over.through : standing(),
})

const console_ = async (page: Page, { shares = [] as unknown[], answer = (() => undefined) as (frame: Frame) => Answer | undefined, email = true } = {}) =>
  scriptWs(page, c => !c.startsWith('auth.'), frame => {
    const own = answer(frame)
    if (own) return own
    const p = frame.payload ?? {}
    switch (frame.command) {
      case 'storage.vault.list': return { data: { vaults: [VAULT] } }
      case 'fs.dir.list': return { data: { vault: 'Family', path: p.path, entry: null, files: p.path === '/' ? FILES : [] } }
      case 'roles.vault.list': return { data: { roles: ROLES } }
      case 'package.options': return { data: { email: email ? { available: true, reason: null } : { available: false, reason: 'not_configured' } } }
      case 'share.through.options': return servers(thisServer())
      case 'share.link.list': return { data: { shares } }
      case 'share.link.create': {
        const direct = p.link_type === 'download' && p.access_mode === 'public'
        return { data: { share: link(p), public_token: TOKEN, url_path: direct ? `/download/link?t=${TOKEN}` : `/share#${TOKEN}`, public_url_path: `/share#${TOKEN}`, ...(direct ? { direct_url_path: `/download/link?t=${TOKEN}` } : {}) } }
      }
      case 'share.link.update': return { data: { share: link() } }
      case 'share.link.rotate_token': return { data: { share: link(), public_token: TOKEN, url_path: `/share#${TOKEN}`, public_url_path: `/share#${TOKEN}` } }
    }
  }, { superAdmin: true })

const last = (sent: Frame[], command: string) => sent.filter(f => f.command === command).at(-1)?.payload
const share = async (page: Page, name: string) => {
  await page.goto('/files/4')
  await page.getByText(name, { exact: true }).click({ button: 'right' })
  await expect(page.getByRole('menuitem', { name: 'Download link…' })).toHaveCount(0)
  await page.getByRole('menuitem', { name: 'Share link…' }).click()
}
const made = (page: Page) => page.getByRole('dialog').locator('code')
const sees = (page: Page) => page.getByTestId('share-what-they-see')

test('a file is just the download unless something else is chosen, and there is one address', async ({ page }) => {
  const sent = await console_(page)
  await share(page, 'notes.txt')
  await expect(page.getByRole('radio', { name: 'Just the download' })).toBeChecked()
  await expect(page.getByRole('radio', { name: 'Let people upload' })).toHaveCount(0)
  await expect(sees(page)).toContainText('The download starts as soon as they open the link.')
  await page.getByLabel('Number of downloads').fill('3')
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect(made(page)).toHaveCount(1)
  await expect(made(page)).toContainText(`/download/link?t=${TOKEN}`)
  await expect(page.getByText('The download starts as soon as they open the link.')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Open it as they do' })).toHaveAttribute('href', new RegExp(`/download/link\\?t=${TOKEN}$`))
  const payload = last(sent, 'share.link.create')
  expect(payload).toMatchObject({ link_type: 'download', access_mode: 'public', target_type: 'file', max_downloads: 3, public_role_assignment: { vault_role_id: 3 }, recipient_role_assignments: [] })
  expect(new Date(String(payload?.expires_at)).getTime()).toBeGreaterThan(Date.now() + 29 * 86_400_000)
})

test('named people can get a folder as just the download', async ({ page }) => {
  const sent = await console_(page)
  await share(page, 'Films')
  await expect(page.getByRole('radio', { name: 'Browse and download' })).toBeChecked()
  await page.getByRole('radio', { name: 'Just the download' }).click()
  await page.getByRole('radio', { name: 'Only people I name' }).click()
  await expect(sees(page)).toContainText('They enter their email address and the code we send there. Then the download starts, as one ZIP file.')
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect(page.getByText('Add at least one address.')).toBeVisible()
  expect(last(sent, 'share.link.create')).toBeUndefined()
  // Typed and never "added" still counts.
  await page.getByLabel('Their email addresses').fill('Alex@example.com')
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect(made(page)).toContainText(`/share#${TOKEN}`)
  expect(last(sent, 'share.link.create')).toMatchObject({
    link_type: 'download', access_mode: 'email_validated', recipient_role_assignments: [{ email: 'alex@example.com', role_assignment: { vault_role_id: 3 } }],
  })
})

test('without email, naming people says why it can’t be chosen', async ({ page }) => {
  await console_(page, { email: false })
  await share(page, 'Films')
  await expect(page.getByRole('radio', { name: 'Only people I name' })).toBeDisabled()
  await expect(page.getByText('this server can’t send email yet')).toBeVisible()
})

test('a link is changed where it is listed; what was left alone isn’t sent', async ({ page }) => {
  const sent = await console_(page, { shares: [link()] })
  const change = async () => {
    await page.goto('/shares')
    await expect(page.getByText('alex@example.com and 1 more')).toBeVisible()
    await page.getByRole('button', { name: 'Link actions' }).click()
    await page.getByRole('menuitem', { name: 'Change…' }).click()
  }
  const save = async () => {
    await page.getByRole('button', { name: 'Save changes' }).click()
    await expect(page.getByText('Link changed')).toBeVisible()
    return last(sent, 'share.link.update')
  }
  await change()
  await page.getByLabel('Number of downloads').fill('10')
  const small = await save()
  expect(small).toMatchObject({ id: 's-1', max_downloads: 10, access_mode: 'email_validated', expires_at: '2099-01-31T12:00:00.000Z' })
  for (const untouched of ['link_type', 'allowed_ops', 'public_role_assignment', 'recipient_role_assignments']) expect(small).not.toHaveProperty(untouched)

  await change()
  await page.getByRole('button', { name: 'Remove sam@example.com' }).click()
  await page.getByRole('radio', { name: 'Just the download' }).click()
  expect(await save()).toMatchObject({
    link_type: 'download', allowed_ops: ['metadata', 'list', 'download'], public_role_assignment: { vault_role_id: 3 },
    recipient_role_assignments: [{ email: 'alex@example.com', role_assignment: { vault_role_id: 3 } }],
  })
})

test('people of an older link whose address wasn’t kept stay on it until its list is changed', async ({ page }) => {
  const sent = await console_(page, { shares: [link({ recipients: [{ email: null, vault_role_id: 2 }, { email: null, vault_role_id: 2 }] })] })
  await page.goto('/shares')
  await expect(page.getByText('2 named people')).toBeVisible()
  await page.getByRole('button', { name: 'Link actions' }).click()
  await page.getByRole('menuitem', { name: 'Change…' }).click()
  await expect(page.getByText('2 people on this older link can open it too')).toBeVisible()
  await page.getByRole('radio', { name: 'Just the download' }).click()
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByText('Add the addresses again')).toBeVisible()
  expect(last(sent, 'share.link.update')).toBeUndefined()
  await page.getByRole('radio', { name: 'Browse and download' }).click()
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByText('Link changed')).toBeVisible()
  expect(last(sent, 'share.link.update')).not.toHaveProperty('recipient_role_assignments')
})

const OPENS = { data: { state: 'opens', origin: 'https://files.example.com', message: 'Checked just now: links open at files.example.com.' } }

test('a link has the server’s public address, and whether it opens there is said before it is copied', async ({ page }) => {
  let state = { state: 'elsewhere', origin: 'https://home.example.com', message: 'Something else answers at home.example.com, so links don’t open there.' }
  const sent = await console_(page, {
    answer: frame =>
      frame.command === 'share.through.options' ? servers(thisServer({ addresses: ['https://home.example.com'] }))
      : frame.command === 'share.address.check' ? { data: state }
      : frame.command === 'share.link.create' ? { data: { share: link({ link_type: 'download' }), public_token: TOKEN, origin: 'https://home.example.com', url_path: `/download/link?t=${TOKEN}`, public_url_path: `/share#${TOKEN}` } }
      : undefined,
  })
  await share(page, 'notes.txt')
  await expect(page.getByText('home.example.com', { exact: true })).toBeVisible()
  await expect(page.getByText('Something else answers at home.example.com')).toBeVisible()
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect(made(page)).toHaveText(`https://home.example.com/download/link?t=${TOKEN}`)
  await expect(page.getByText('Something else answers at home.example.com')).toBeVisible()
  state = { ...state, state: 'opens', message: 'Checked just now: links open at home.example.com.' }
  await page.getByRole('button', { name: 'Check again' }).click()
  await expect(page.getByText('Checked just now: links open at home.example.com.')).toBeVisible()
  expect(last(sent, 'share.address.check')).toEqual({ node_id: null, address: 'https://home.example.com' })
})

test('without a public address the dialog says how far the link reaches', async ({ page }) => {
  await console_(page, { answer: frame => (frame.command === 'share.address.check' ? { data: { state: 'no_address', origin: null, message: 'This server has no public address yet.' } } : undefined) })
  await share(page, 'notes.txt')
  await expect(page.getByText('This server has no public address yet, so the link only works for people in your network.')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Add a public address' })).toHaveAttribute('href', '/settings/network#public_addresses')
})

test('Share through lists every address of every server, and why one can’t be picked', async ({ page }) => {
  const sent = await console_(page, {
    answer: frame =>
      frame.command === 'share.through.options' ?
        servers(thisServer(), vps(), vps({ node_id: 'n-attic', peer: 4, name: 'attic', addresses: ['https://attic.example.com'], problem: 'away', message: 'attic isn’t connected to this server right now.' }), vps({ node_id: 'n-office', peer: 5, name: 'office', addresses: [], problem: 'off', message: 'office offers to hand out this server’s links.', fix: 'allow' }))
      : frame.command === 'share.address.check' ? OPENS
      : frame.command === 'peer.proxy.set' ? { data: { peer: {} } }
      : frame.command === 'share.link.create' && (frame.payload?.through as { node_id: string | null }).node_id ? { data: { share: link({ through: atVps() }), public_token: TOKEN, origin: 'https://files.example.org', url_path: `/share#${TOKEN}.${HOME}`, public_url_path: `/share#${TOKEN}.${HOME}` } }
      : undefined,
  })
  await share(page, 'Films')
  const menu = page.getByLabel('Share through')
  // An address people can reach.
  await expect(menu).toHaveValue(key(VPS, 'https://files.example.com'))
  await expect(menu.locator('optgroup')).toHaveCount(4)
  await expect(menu.locator('optgroup').first()).toHaveAttribute('label', 'This server (home)')
  await expect(menu.locator('option')).toHaveText(['Only in your network', 'files.example.com', 'files.example.org', 'attic.example.com (not connected right now)', 'Not allowed yet'])
  await expect(menu.locator('option:disabled')).toHaveCount(2)
  await expect(page.getByText('Checked just now: links open at files.example.com.')).toBeVisible()
  await expect(page.getByRole('radio', { name: 'Browse and download' })).toBeChecked()
  // Whoever may allow another server does it right here.
  await page.getByRole('button', { name: 'Allow it' }).click()
  await expect.poll(() => last(sent, 'peer.proxy.set')).toEqual({ peer: '5', allow: true })

  await menu.selectOption(key(VPS, 'https://files.example.org'))
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect(made(page)).toHaveText(`https://files.example.org/share#${TOKEN}.${HOME}`)
  expect(last(sent, 'share.link.create')).toMatchObject({ link_type: 'access', through: { node_id: VPS, address: 'https://files.example.org' } })
  expect(last(sent, 'share.address.check')).toEqual({ node_id: VPS, address: 'https://files.example.org' })
  // The next link starts where this one went.
  await page.getByRole('button', { name: 'Create another' }).click()
  await expect(menu).toHaveValue(key(VPS, 'https://files.example.org'))

  // Every kind of link goes through.
  await page.getByRole('radio', { name: 'Let people upload' }).click()
  await expect(page.getByText('The files come to this server as they are sent')).toBeVisible()
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect(made(page)).toContainText(`https://files.example.org/share#${TOKEN}`)
  expect(last(sent, 'share.link.create')).toMatchObject({ link_type: 'upload', through: { node_id: VPS, address: 'https://files.example.org' } })
})

test('a link that doesn’t open is marked, and moving it to another address is a new link', async ({ page }) => {
  const cut = link({ link_type: 'download', access_mode: 'public', recipients: [], through: atVps({ problem: 'declined', message: 'vps doesn’t hand out this server’s links.' }) })
  const sent = await console_(page, {
    shares: [cut],
    answer: frame =>
      frame.command === 'share.through.options' ? servers(thisServer({ addresses: ['https://home.example.com'] }), vps({ problem: 'declined', message: 'vps doesn’t hand out this server’s links.' }))
      : frame.command === 'share.link.update' && frame.payload?.through ? { data: { share: link(), public_token: TOKEN, origin: 'https://home.example.com', url_path: `/share#${TOKEN}`, public_url_path: `/share#${TOKEN}` } }
      : undefined,
  })
  await page.goto('/shares')
  await expect(page.getByText('doesn’t open')).toBeVisible()
  await expect(page.getByText('Opens at files.example.com (vps)')).toBeVisible()
  const change = async () => {
    await page.getByRole('button', { name: 'Link actions' }).click()
    await page.getByRole('menuitem', { name: 'Change…' }).click()
  }
  await change()
  const menu = page.getByLabel('Share through')
  await expect(menu).toHaveValue(key(VPS, 'https://files.example.com'))
  await expect(page.getByText('vps doesn’t hand out this server’s links.')).toBeVisible()
  await page.getByLabel('Number of downloads').fill('5')
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByText('Link changed')).toBeVisible()
  expect(last(sent, 'share.link.update')).not.toHaveProperty('through')

  await change()
  await menu.selectOption(key(null, 'https://home.example.com'))
  await expect(page.getByText('The one people have now stops working as soon as you save.')).toBeVisible()
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByText('Link moved')).toBeVisible()
  expect(last(sent, 'share.link.update')).toMatchObject({ through: { node_id: null, address: 'https://home.example.com' } })
  await expect(page.locator('code', { hasText: `https://home.example.com/share#${TOKEN}` })).toBeVisible()
})

test('several things or a message is a gift, one click away', async ({ page }) => {
  await console_(page)
  await share(page, 'Films')
  await page.getByRole('button', { name: 'Make a gift' }).click()
  await expect(page).toHaveURL(/\/gifts\/new/)
  await expect(page.getByRole('treeitem', { name: 'Films', exact: true }).locator('input')).toBeChecked()
})
