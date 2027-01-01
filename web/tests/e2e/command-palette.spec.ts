import { expect, test, type Page } from '@playwright/test'
import { NOW, OFFLINE, scriptWs, type Frame, type ScriptedRole } from './helpers/scriptedWs'

// Search or jump to (⌘K): what it finds, what it does, and that it only offers what the account may do.
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/command-palette.spec.ts

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const iso = new Date((NOW - 3600) * 1000).toISOString()
const vault = (id: number, name: string) => ({
  id, name, slug: name.toLowerCase(), fuse_name: null, effective_fuse_name: name.toLowerCase(), description: '', type: 'local', owner_id: 7, owner: 'e2e-user', quota: 0, is_active: true, created_at: iso,
})
const share = {
  id: 's1', vault_id: 5, root_entry_id: 3, root_path: '/Photos/Wedding', target_type: 'directory', link_type: 'download', access_mode: 'public', allowed_ops: 0, public_label: 'Wedding pictures', created_at: iso,
}
const user = { id: 9, name: 'hannah', email: 'hannah@example.com', is_active: true, created_at: iso, admin_role: { id: 2, name: 'user', permissions: [] }, vault_roles: [] }
const settings = { caching: { max_size_bytes: 10_000_000_000, thumbnails: { sizes: [128], expiry_days: 30 } }, auth: { access_token_expiry_minutes: 60 } }

const start = async (page: Page, { role = 'all' as ScriptedRole, path = '/files/5' } = {}) => {
  const sent = await scriptWs(
    page,
    c => /^(storage\.vault\.(list|get)|fs\.dir\.list|auth\.users\.list|share\.link\.list|settings\.get|peer\.list|settings\.policy\.get)$/.test(c),
    (frame: Frame) =>
      ({
        'storage.vault.list': { data: { vaults: [vault(5, 'Family'), vault(6, 'Studio')] } },
        'storage.vault.get': { data: { vault: vault(Number(frame.payload?.id ?? 5), 'Studio') } },
        'fs.dir.list': { data: { vault: 'Family', path: '/', entry: null, files: [] } },
        'auth.users.list': { data: { users: [user] } },
        'share.link.list': { data: { shares: [share] } },
        'settings.get': { data: { settings } },
        'peer.list': { data: { peers: [] } },
      })[frame.command],
    { superAdmin: role },
  )
  await page.goto(path)
  await expect(page.getByRole('button', { name: /Search or jump to/ })).toBeVisible()
  return sent
}
const palette = (page: Page) => page.getByRole('dialog', { name: 'Search and commands' })
const picked = (page: Page) => palette(page).locator('[cmdk-item][data-selected=true]')
const open = async (page: Page) => {
  await expect(page.getByRole('button', { name: /Search or jump to/ })).toBeVisible()
  await page.keyboard.press('ControlOrMeta+k')
  await expect(palette(page)).toBeVisible()
  await expect(picked(page)).toHaveCount(1)
}

test('a few letters and Enter lead to a page, a vault, a person, a link or a setting', async ({ page }) => {
  await start(page)
  for (const [typed, name, url] of [
    ['setings', 'Settings', /\/settings$/],
    ['fam set', 'Family settings', /\/vaults\/5\/settings$/],
    ['hannah', 'hannah', /\/users\/hannah$/],
    ['stud', 'Studio', /\/files\/6$/],
  ] as const) {
    await open(page)
    await page.keyboard.type(typed)
    await expect(picked(page)).toContainText(name)
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(url)
    await expect(palette(page)).toHaveCount(0)
  }
  // A setting is found by its words too, and its place is opened.
  await open(page)
  await page.keyboard.type('thumbnail siz')
  await expect(picked(page)).toContainText('Storage')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/settings\/storage#setting-caching\.thumbnails\.sizes$/)

  await open(page)
  await page.keyboard.type('wedding')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/shares$/)
  await expect(page.locator('#share-s1')).toBeInViewport()
})

test('arrow keys move, results are grouped, and nothing found says so', async ({ page }) => {
  await start(page)
  await open(page)
  await page.keyboard.type('family')
  await expect(palette(page).getByText('Vaults', { exact: true }).first()).toBeVisible()
  const first = await picked(page).getAttribute('data-value')
  await page.keyboard.press('ArrowDown')
  await expect(picked(page)).not.toHaveAttribute('data-value', first!)
  await page.keyboard.press('ArrowUp')
  await expect(picked(page)).toHaveAttribute('data-value', first!)
  await page.keyboard.press('ArrowUp') // round to the last one
  await expect(picked(page)).not.toHaveAttribute('data-value', first!)
  await page.keyboard.type(' zzzz')
  await expect(palette(page)).toContainText('Nothing is called “family zzzz” here')
  await page.keyboard.press('Escape')
  await expect(palette(page)).toHaveCount(0)
})

test('empty, it starts with where you were', async ({ page }) => {
  await start(page)
  await page.goto('/vaults/6/settings')
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
  await page.goto('/shares')
  await open(page)
  await expect(palette(page).locator('[cmdk-group-heading]').first()).toHaveText('Where you were')
  await expect(picked(page)).toContainText('Studio settings')
  await page.keyboard.press('ArrowDown')
  await expect(picked(page)).toContainText('Family')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/files\/5$/)
})

test('an action opens its dialog, on the page it belongs to and in a new tab', async ({ page, context }) => {
  await start(page)
  await open(page)
  await page.keyboard.type('link a server')
  await expect(picked(page)).toContainText('Link a server')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/linked-servers$/)
  await expect(page.getByRole('dialog', { name: 'Link a server' })).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)

  // Already there: again.
  await open(page)
  await page.keyboard.type('link a server')
  await page.keyboard.press('Enter')
  await expect(page.getByRole('dialog', { name: 'Link a server' })).toBeVisible()
  await page.keyboard.press('Escape')

  await open(page)
  await page.keyboard.type('new vault')
  const tab = context.waitForEvent('page')
  await page.keyboard.press('ControlOrMeta+Enter')
  await expect(await tab).toHaveURL(/\/vaults\/new$/)
  await expect(page).toHaveURL(/\/linked-servers$/)
  await expect(palette(page)).toBeVisible()
})

test('a plain user is offered nothing the server would refuse, and nothing is asked for', async ({ page }) => {
  const sent = await start(page, { role: false })
  await open(page)
  for (const name of ['New vault', 'Link a server', 'Invite a user', 'New role', 'Add a provider credential']) await expect(palette(page).getByText(name, { exact: true })).toHaveCount(0)
  await expect(palette(page).getByText('Pair a device', { exact: true })).toBeVisible()
  await page.keyboard.type('thumbnail')
  await expect(palette(page)).toContainText('Nothing is called')
  expect(sent.filter(f => f.command === 'settings.get' || f.command === 'auth.users.list')).toEqual([])
})

test('a user who may only invite is offered just that', async ({ page }) => {
  await start(page, { role: ['admin.identities.users.view', 'admin.identities.users.add'] })
  await open(page)
  await expect(palette(page).getByText('Invite a user', { exact: true })).toBeVisible()
  await expect(palette(page).getByText('New vault', { exact: true })).toHaveCount(0)
})

// --- an account with only a role on somebody else's vault

const unlocked = { required: false, by: null, allow_s3: false, allow_shares: false, verified: false, expires_in: null }
const reachable = (id: number, name: string, over = {}) => ({ ...vault(id, name), owner_id: 8, owner: 'hannah', browse: true, manage: false, via: ['vault_role'], vault_uid: null, identity_check: unlocked, ...over })

test('an account with only a role on a vault of somebody else finds it in Files, Gifts, Shares and here', async ({ page }) => {
  const sent = await scriptWs(
    page,
    c => /^(storage\.vault\.|fs\.dir\.list|share\.link\.list|settings\.policy\.get)/.test(c),
    (frame: Frame) =>
      ({
        'storage.vault.list': { data: { vaults: [] } },
        // The last is this account's own, without a role that opens it.
        'storage.vault.accessible.list': { data: { vaults: [reachable(5, 'Family'), reachable(6, 'Studio'), reachable(8, 'Closed', { browse: false, via: ['owner'] })] } },
        'fs.dir.list': { data: { vault: 'Family', path: '/', entry: null, files: [] } },
        'share.link.list': { data: { shares: [] } },
      })[frame.command],
    { superAdmin: [] },
  )
  await page.goto('/files')
  await expect(page).toHaveURL(/\/files\/5$/)
  await page.locator('button[aria-haspopup=menu]').filter({ hasText: 'Family' }).click()
  await expect(page.getByRole('menuitem')).toHaveText(['Family', 'Studio'])
  await page.getByRole('menuitem', { name: 'Studio' }).click()
  await expect(page).toHaveURL(/\/files\/6$/)
  expect(sent.some(f => f.command === 'fs.dir.list' && f.payload?.vault_id === 6)).toBe(true)
  // Nothing here to administer, so that list isn't asked for.
  expect(sent.some(f => f.command === 'storage.vault.list')).toBe(false)

  await open(page)
  await page.keyboard.type('family')
  await expect(palette(page).getByRole('option', { name: /Family.*Files/ })).toBeVisible()
  await expect(palette(page).getByRole('option', { name: /Family settings/ })).toHaveCount(0)
  await page.keyboard.press('Escape')

  await page.goto('/shares')
  await expect(page.getByLabel('Filter by vault').locator('option')).toHaveText(['All vaults', 'Family', 'Studio', 'Closed'])
  await page.goto('/gifts/new')
  // Only those it can open, and a list's options are never "visible".
  await expect(page.locator('main option')).toHaveText(['Family', 'Studio'])
  await expect(page.getByText('There is no vault you can open')).toHaveCount(0)
})
