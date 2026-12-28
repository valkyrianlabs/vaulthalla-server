import { expect, test, type Page } from '@playwright/test'
import { NOW, reply, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// Packages (design/sharing/packages.md; "gifts" in the console), against scripted answers of package.* and fs.search:
// picking, wrapping up, the list, and the recipient's page. Needs no daemon (VAULTHALLA_E2E_OFFLINE=1).

const GB = 2 ** 30
const TOKEN = 'vhs_5a1f3c62-8f4b-4b1d-9f27-0c6f2b7a9d10_abcdefghjkmnpqrstvwxyz'
const ODD = 'Oma’s “film” #1 – 100% & more + 🎄.mkv'

const entry = (id: number, path: string, size: number, files?: number) => ({
  id, path, name: path.slice(path.lastIndexOf('/') + 1), type: files === undefined ? 'file' : 'directory', size_bytes: size,
  ...(files === undefined ? { mime_type: 'video/x-matroska' } : { file_count: files, subdirectory_count: 0 }), updated_at: NOW - id,
})
const TREE: Record<string, ReturnType<typeof entry>[]> = {
  '/': [entry(10, '/Films', 118 * GB, 3), entry(20, '/Photos', 9 * GB, 3000), entry(30, '/notes.txt', 2000)],
  '/Films': [entry(11, '/Films/Christmas 1994.mkv', 66 * GB), entry(12, `/Films/${ODD}`, 52 * GB), entry(13, '/Films/raw.dv', 1000)],
  '/Photos': Array.from({ length: 3000 }, (_, i) => entry(100 + i, `/Photos/IMG_${String(i).padStart(4, '0')}.jpg`, 3_000_000)),
}
const ALL = Object.values(TREE).flat()
const VAULT = { id: 4, name: 'Family', slug: 'family', type: 'local', is_active: true, owner_id: 7, mount_point: 'family', allow_fs_write: true, quota: 0, created_at: NOW }

const pack = (over: Record<string, unknown> = {}) => ({
  id: '5a1f3c62-8f4b-4b1d-9f27-0c6f2b7a9d10', vault_id: 4, name: 'Films from the old tapes', recipient: 'Alex', sender: 'Cooper', message: 'Enjoy!', state: 'active',
  until: '2099-01-31T12:00:00Z', emails: [], items: [{ name: 'Films', type: 'directory', files: 2, size_bytes: 118 * GB }], files: 2, size_bytes: 118 * GB, missing: 0, changed: 0, moved: 0, opens: 3, downloads: 1,
  last_download_at: '2026-12-01T12:00:00Z', created_at: '2026-11-01T12:00:00Z', packed_at: '2026-11-01T12:00:00Z', via: null, via_denied: false, owner: 'e2e-user', mine: true,
  notify: true, transfers: { running: 0, interrupted: 0, complete: 0, latest: null }, ...over,
})

// The answer of package.get.
const got = (one: ReturnType<typeof pack>, picks: unknown[] = [], over: Record<string, unknown> = {}) => ({
  data: { package: one, picks, missing_paths: [], changed_paths: [], moved_paths: [], added: 0, added_paths: [], ...over },
})

// A linked server that hands out this one's packages.
const VPS = { node_id: '7d0f2a52-6a6b-4a43-9a0b-0f5b1c2d3e4f', name: 'vps', url: 'https://files.example.com' }
const HERE = { origin: null, url_path: `/gift#${TOKEN}` }
const HOME = '0b9e6c1d-5a7f-4c22-8f0e-3d2c1b0a9f8e'  // the server the console is on: a link through another one names it
const THERE = { origin: VPS.url, url_path: `/gift#${TOKEN}.${HOME}` }

const console_ = (page: Page, answer: (frame: Frame) => Answer | undefined = () => undefined, email = true) =>
  scriptWs(page, c => !c.startsWith('auth.'), frame => {
    const own = answer(frame)
    if (own) return own
    switch (frame.command) {
      case 'storage.vault.list': return { data: { vaults: [VAULT, { ...VAULT, id: 5, name: 'Studio', slug: 'studio' }] } }
      case 'fs.dir.list': { const path = String(frame.payload?.path); return { data: { vault: 'Family', path, entry: null, files: TREE[path] ?? [] } } }
      case 'fs.search': return { data: { entries: ALL.filter(e => e.name.toLowerCase().includes(String(frame.payload?.query).toLowerCase())), more: false } }
      case 'package.options': return { data: { email: email ? { available: true, reason: null } : { available: false, reason: 'not_configured' }, server_vaults: [], servers: [] } }
      case 'package.list': return { data: { packages: [pack()] } }
      case 'package.link': return { data: HERE }
      case 'package.create': case 'package.update': return { data: { package: pack(), link: HERE } }
    }
  }, { superAdmin: true })

const last = (sent: Frame[], command: string) => sent.filter(f => f.command === command).at(-1)?.payload
const item = (page: Page, name: string) => page.getByRole('tree').getByRole('treeitem', { name, exact: true })

test('picks folders and files, leaves some out, and sends the rules', async ({ page }) => {
  const sent = await console_(page)
  await page.goto('/gifts/new')
  await item(page, 'Films').locator('input').click()
  await item(page, 'Films').click()
  await item(page, 'raw.dv').locator('input').click()
  await item(page, 'notes.txt').locator('input').click()
  await expect(item(page, 'Films').locator('input')).toHaveJSProperty('indeterminate', true)

  await page.getByRole('button', { name: 'Wrap it up' }).last().click()
  await page.getByLabel('Title', { exact: true }).fill('Für Alex: 50% + 🎁')
  await page.getByLabel('Name on the gift').fill('Alex')
  await page.getByRole('radio', { name: 'Only people I name' }).click()
  await page.getByLabel('Their email addresses').fill('Alex@example.com, sam@example.com')
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect(page.getByText('is ready')).toBeVisible()
  await expect(page.getByText(`/gift#${TOKEN}`)).toBeVisible()

  const payload = last(sent, 'package.create')
  expect(payload).toMatchObject({ vault_id: 4, name: 'Für Alex: 50% + 🎁', recipient: 'Alex', sender: 'e2e-user', draft: false, emails: ['alex@example.com', 'sam@example.com'] })
  expect(payload?.picks).toEqual([{ entry_id: 10, include: true }, { entry_id: 13, include: false }, { entry_id: 30, include: true }])
  expect(new Date(String(payload?.until)).getTime()).toBeGreaterThan(Date.now() + 29 * 86_400_000)
})

test('one gift for several people: who may open it is asked first, and the printed name has no part in it', async ({ page }) => {
  const sent = await console_(page)
  await page.goto('/gifts/new')
  await item(page, 'Films').locator('input').click()
  await page.getByRole('button', { name: 'Wrap it up' }).last().click()
  const box = page.getByLabel('Their email addresses')
  await expect(box).toHaveCount(0)
  await page.getByRole('radio', { name: 'Only people I name' }).click()

  // Pasted as a mail program copies them, one typed, one taken off again.
  await box.focus()
  await box.evaluate(input => {
    const clipboardData = new DataTransfer()
    clipboardData.setData('text', 'Alex Smith <alex@example.com>; Sam <sam@example.com>\nnobody')
    input.dispatchEvent(new ClipboardEvent('paste', { clipboardData, bubbles: true, cancelable: true }))
  })
  await expect(page.getByText('“nobody” is no email address.')).toBeVisible()
  await box.fill('')
  await box.pressSequentially('jo@example.com,')
  await expect(page.getByRole('listitem').filter({ hasText: 'jo@example.com' })).toBeVisible()
  await page.getByRole('button', { name: 'Remove sam@example.com' }).click()
  await page.getByLabel('Title', { exact: true }).fill('Films')
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect(page.getByText('Send this link to all 2 people you listed')).toBeVisible()
  expect(last(sent, 'package.create')).toMatchObject({ emails: ['alex@example.com', 'jo@example.com'], recipient: '' })
})

test('a folder of thousands opens, by keyboard too, and only what is on screen exists', async ({ page }) => {
  await console_(page)
  await page.goto('/gifts/new')
  await expect(item(page, 'Photos')).toBeVisible()
  await page.getByRole('tree').focus()
  await page.keyboard.type('pho')
  await page.keyboard.press('ArrowRight')
  await expect(item(page, 'IMG_0000.jpg')).toBeVisible()
  expect(await page.getByRole('treeitem').count()).toBeLessThan(80)
  await page.keyboard.press('ArrowDown')
  await page.keyboard.press('Space')
  await expect(item(page, 'IMG_0000.jpg').locator('input')).toBeChecked()
  await expect(page.getByRole('button', { name: 'Wrap it up' }).last()).toBeEnabled()
})

test('search finds files anywhere in the vault, whatever they are called', async ({ page }) => {
  const sent = await console_(page)
  await page.goto('/gifts/new')
  await expect(item(page, 'Films')).toBeVisible()
  await page.keyboard.press('/')
  await page.getByRole('searchbox').fill('100% & more')
  await item(page, ODD).locator('input').click()
  expect(last(sent, 'fs.search')).toMatchObject({ vault_id: 4, query: '100% & more' })
  await page.getByRole('button', { name: 'Wrap it up' }).last().click()
  await expect(page.getByLabel('What they will see').getByText(ODD)).toBeVisible()
  await expect(page.getByLabel('What they will see').getByText('in one file')).toBeVisible()
})

test('changing the words of a sent one leaves its contents alone; other picks pack it again', async ({ page }) => {
  const picks = [{ entry_id: 10, include: true, name: 'Films', path: '/Films', type: 'directory', files: 3, size_bytes: 118 * GB }]
  const sent = await console_(page, frame => (frame.command === 'package.get' ? got(pack({ until: '2026-01-01T00:00:00Z', state: 'expired' }), picks) : undefined))
  await page.goto(`/gifts/${pack().id}?step=wrap`)
  await page.getByLabel('Message').fill('Enjoy them!')
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page).toHaveURL(/\/gifts$/)
  const payload = last(sent, 'package.update')
  expect(payload).toMatchObject({ message: 'Enjoy them!' })
  for (const untouched of ['picks', 'until', 'draft']) expect(payload).not.toHaveProperty(untouched)

  await page.goto(`/gifts/${pack().id}`)
  await item(page, 'notes.txt').locator('input').click()
  await page.getByRole('button', { name: 'Review and save' }).click()
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page).toHaveURL(/\/gifts$/)
  expect(last(sent, 'package.update')?.picks).toEqual([{ entry_id: 10, include: true }, { entry_id: 30, include: true }])
})

test('its link opens at a linked server where this one has no public address, and the last choice is remembered', async ({ page }) => {
  const sent = await console_(page, frame =>
    frame.command === 'package.options' ? { data: { email: { available: true, reason: null }, server_vaults: [4], servers: [VPS] } }
    : frame.command === 'package.create' ? { data: { package: pack({ via: VPS }), link: THERE } }
    : undefined)
  const wrap = async () => {
    await page.goto('/gifts/new')
    await item(page, 'Films').locator('input').click()
    await page.getByRole('button', { name: 'Wrap it up' }).last().click()
    await page.getByLabel('Title', { exact: true }).fill('Films')
  }
  await wrap()
  await expect(page.getByLabel('Link opens at')).toHaveValue(VPS.node_id)
  await expect(page.getByLabel('Link opens at').locator('option:checked')).toHaveText('vps (files.example.com)')
  await expect(page.getByText('keeps nothing, but whoever runs it could read them')).toBeVisible()
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect(page.getByText(`https://files.example.com/gift#${TOKEN}.${HOME}`)).toBeVisible()
  expect(last(sent, 'package.create')).toMatchObject({ via: VPS.node_id })
  await wrap()
  await expect(page.getByLabel('Link opens at')).toHaveValue(VPS.node_id)
  await page.getByLabel('Link opens at').selectOption('')
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect.poll(() => last(sent, 'package.create')?.via).toBeNull()
  await wrap()
  await expect(page.getByLabel('Link opens at')).toHaveValue('')
})

test('a server that stopped handing out is said, and no link that leads nowhere is offered', async ({ page }) => {
  const sent = await console_(page, frame => {
    const cut = pack({ via: { ...VPS, url: null } })
    if (frame.command === 'package.list') return { data: { packages: [cut] } }
    if (frame.command === 'package.get') return got(cut, [{ entry_id: 10, include: true, name: 'Films', path: '/Films', type: 'directory', files: 3, size_bytes: 118 * GB }])
  })
  await page.goto('/gifts')
  await page.getByText(pack().name).click()
  await expect(page.getByText('vps doesn’t hand out gifts of this server at the moment')).toBeVisible()
  expect(sent.filter(f => f.command === 'package.link')).toEqual([])
  await page.goto(`/gifts/${pack().id}?step=wrap`)
  await expect(page.getByLabel('Link opens at')).toHaveValue(VPS.node_id)
  await page.getByLabel('Link opens at').selectOption('')
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect.poll(() => last(sent, 'package.update')).toMatchObject({ via: null })
})

test('who may not send through a linked server is not offered one', async ({ page }) => {
  await page.addInitScript(node => localStorage.setItem('vh.package.via', node), VPS.node_id)
  const sent = await console_(page, frame =>
    frame.command === 'package.options' ? { data: { email: { available: true, reason: null }, server_vaults: [5], servers: [VPS] } } : undefined)
  await page.goto('/gifts/new')
  await item(page, 'Films').locator('input').click()
  await page.getByRole('button', { name: 'Wrap it up' }).last().click()
  await page.getByLabel('Title', { exact: true }).fill('Films')
  await expect(page.getByLabel('Stays active for')).toBeVisible()
  await expect(page.getByLabel('Link opens at')).toHaveCount(0)
  // Not even as what was chosen last.
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect.poll(() => last(sent, 'package.create')).toMatchObject({ via: null })
})

test('whoever loses the right to send through a linked server is told, and can let the link open here', async ({ page }) => {
  const denied = pack({ via: VPS, via_denied: true })
  const sent = await console_(page, frame => {
    if (frame.command === 'package.options') return { data: { email: { available: true, reason: null }, server_vaults: [], servers: [VPS] } }
    if (frame.command === 'package.list') return { data: { packages: [denied, pack({ id: '6b2f4d73-9a5c-4c2e-8a38-1d7a3c8b0e21', name: 'Of somebody else', mine: false, owner: 'maria', message: null, items: [], via: VPS, via_denied: true })] } }
    if (frame.command === 'package.get') return got(denied, [{ entry_id: 10, include: true, name: 'Films', path: '/Films', type: 'directory', files: 3, size_bytes: 118 * GB }])
  })
  await page.goto('/gifts')
  await page.getByText('Of somebody else').click()
  await expect(page.getByText('maria may not send files of this vault through vps any more')).toBeVisible()
  await page.keyboard.press('Escape')
  await page.getByText(pack().name).click()
  await expect(page.getByText('You may not send files of this vault through vps any more')).toBeVisible()
  expect(sent.filter(f => f.command === 'package.link')).toEqual([])
  await page.goto(`/gifts/${pack().id}?step=wrap`)
  await expect(page.getByLabel('Link opens at')).toHaveValue(VPS.node_id)
  await expect(page.getByLabel('Link opens at').locator('option')).toHaveText([/^This server/, 'vps (not allowed any more)'])
  await expect(page.getByText('ask an admin for the permission “Send files through a linked server”')).toBeVisible()
  await page.getByLabel('Link opens at').selectOption('')
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect.poll(() => last(sent, 'package.update')).toMatchObject({ via: null })
})

test('without email the option says why', async ({ page }) => {
  await console_(page, undefined, false)
  await page.goto('/gifts/new')
  await item(page, 'Films').locator('input').click()
  await page.getByRole('button', { name: 'Wrap it up' }).last().click()
  await expect(page.getByText('this server can’t send email yet')).toBeVisible()
  await expect(page.getByRole('radio', { name: 'Only people I name' })).toBeDisabled()
})

test('a refusal is shown and nothing is lost', async ({ page }) => {
  await console_(page, frame => (frame.command === 'package.create' ? { error: 'You can\'t send "Films/raw.dv"', code: 'denied' } : undefined))
  await page.goto('/gifts/new')
  await item(page, 'Films').locator('input').click()
  await page.getByRole('button', { name: 'Wrap it up' }).last().click()
  await page.getByLabel('Title', { exact: true }).fill('Films')
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect(page.getByText('You can\'t send "Films/raw.dv"')).toBeVisible()
  await expect(page.getByLabel('Title', { exact: true })).toHaveValue('Films')
})

test('the list pauses, ends and copies; somebody else’s shows no contents', async ({ page }) => {
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'])
  const theirs = pack({ id: '6b203c62-8f4b-4b1d-9f27-0c6f2b7a9d10', name: 'Somebody’s', owner: 'sam', mine: false, message: null, items: [], state: 'paused' })
  const sent = await console_(page, frame =>
    frame.command === 'package.list' ? { data: { packages: [pack(), theirs] } }
    : ['package.pause', 'package.resume', 'package.end'].includes(frame.command) ? { data: { paused: true, ended: true } }
    : undefined)
  await page.goto('/gifts')
  const menu = async (name: string, action: string) => {
    await page.getByRole('button', { name: `Actions for ${name}` }).click()
    await page.getByRole('menuitem', { name: action }).click()
  }
  await menu(pack().name, 'Copy link')
  await expect(page.getByText('Link copied')).toBeVisible()
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(new URL(`/gift#${TOKEN}`, page.url()).toString())
  await menu(pack().name, 'Pause')
  await expect.poll(() => last(sent, 'package.pause')).toEqual({ id: pack().id })
  await menu('Somebody’s', 'End it…')
  await page.getByRole('button', { name: 'End it' }).click()
  await expect.poll(() => last(sent, 'package.end')).toEqual({ id: theirs.id })
  await page.getByRole('button', { name: 'Actions for Somebody’s' }).click()
  await expect(page.getByRole('menuitem', { name: 'End it…' })).toBeVisible()
  for (const theirsToDo of ['Copy link', 'Resume']) await expect(page.getByRole('menuitem', { name: theirsToDo })).toHaveCount(0)
})

test('what was saved keeps its meaning: an email check without addresses, an end that has passed', async ({ page }) => {
  const picks = [{ entry_id: 10, include: true, name: 'Films', path: '/Films', type: 'directory', files: 3, size_bytes: 118 * GB }]
  let answers = 0
  const sent = await console_(page, frame =>
    frame.command === 'package.get' ? got(pack({ state: 'draft', until: '2026-01-01T00:00:00Z', opens: ++answers }), picks) : undefined)
  await page.goto(`/gifts/${pack().id}?step=wrap`)
  await expect(page.getByLabel('Stays active for')).toHaveValue('30')
  await page.getByRole('radio', { name: 'Only people I name' }).click()
  await expect(page.getByText('Add at least one address.')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Save as draft' })).toBeDisabled()
  await expect(page.getByRole('button', { name: 'Create link' })).toBeDisabled()
  await page.getByLabel('Their email addresses').fill('alex@example.com')
  await page.getByRole('button', { name: 'Create link' }).click()
  await expect(page.getByText('is ready')).toBeVisible()
  expect(new Date(String(last(sent, 'package.update')?.until)).getTime()).toBeGreaterThan(Date.now())
})

test('a sent one that is read again meanwhile is not packed again', async ({ page }) => {
  const picks = [{ entry_id: 10, include: true, name: 'Films', path: '/Films', type: 'directory', files: 3, size_bytes: 118 * GB }]
  let opens = 0
  const sent = await console_(page, frame => (frame.command === 'package.get' ? got(pack({ opens: ++opens }), picks.map(p => ({ ...p, files: opens }))) : undefined))
  await page.goto(`/gifts/${pack().id}?step=wrap`)
  await page.getByLabel('Message').fill('Enjoy them!')
  await page.evaluate(() => { window.dispatchEvent(new Event('offline')); window.dispatchEvent(new Event('online')) })
  await expect.poll(() => sent.filter(f => f.command === 'package.get').length).toBeGreaterThan(1)
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page).toHaveURL(/\/gifts$/)
  expect(last(sent, 'package.update')).not.toHaveProperty('picks')
})

test('says what became of a gift’s files since it was wrapped, and that it is incomplete', async ({ page }) => {
  const one = pack({ files: 1, missing: 6, changed: 1, moved: 1 })
  const draft = pack({ id: '7c203c62-8f4b-4b1d-9f27-0c6f2b7a9d10', name: 'Not sent yet', state: 'draft', missing: 2 })
  const theirs = pack({ id: '6b203c62-8f4b-4b1d-9f27-0c6f2b7a9d10', name: 'Somebody’s', owner: 'sam', mine: false, message: null, items: [], missing: 1 })
  const picks = [{ entry_id: 10, include: true, name: 'Films', path: '/Films', type: 'directory', files: 3, size_bytes: 118 * GB }]
  const sent = await console_(page, frame =>
    frame.command === 'package.list' ? { data: { packages: [one, draft, theirs] } }
    : frame.command === 'package.get' ? got(one, picks, {
      missing_paths: Array.from({ length: 6 }, (_, i) => `Films/tape ${i + 1}.mkv`), changed_paths: ['Films/new cut.mkv'],
      moved_paths: [{ path: 'Films/old name.mkv', to: '/Tapes/new name.mkv' }], added: 1, added_paths: ['Films/late.mkv'],
    })
    : undefined)
  await page.goto('/gifts')
  const row = (name: string) => page.getByRole('row').filter({ hasText: name })
  await expect(row(one.name).getByText('Incomplete')).toBeVisible()
  await expect(row(one.name).getByText('6 missing, 1 changed, 1 moved')).toBeVisible()
  await expect(row('Not sent yet').getByText('Incomplete')).toHaveCount(0)
  await expect(row('Somebody’s').getByText('1 missing')).toBeVisible()

  await row(one.name).getByRole('button', { name: one.name }).first().click()
  const sheet = page.getByRole('dialog')
  for (const text of [
    '6 files were deleted from the vault', 'The download goes out without them', 'Films/tape 5.mkv', 'and 1 more', '1 file has new content', 'Films/new cut.mkv',
    '1 file was moved or renamed in the vault', 'Films/old name.mkv is now /Tapes/new name.mkv', '1 file is new in what you picked', 'Films/late.mkv',
  ]) await expect(sheet.getByText(text)).toBeVisible()
  await expect(sheet.getByText('Films/tape 6.mkv')).toHaveCount(0)
  await sheet.getByRole('button', { name: 'Pack it again' }).click()
  await page.getByRole('button', { name: 'Pack again' }).click()
  await expect.poll(() => last(sent, 'package.update')?.picks).toEqual([{ entry_id: 10, include: true }])
})

test('somebody else’s says that it is incomplete, and names nothing', async ({ page }) => {
  const theirs = pack({ name: 'Somebody’s', owner: 'sam', mine: false, message: null, items: [], files: 1, missing: 2 })
  const sent = await console_(page, frame => (frame.command === 'package.list' ? { data: { packages: [theirs] } } : undefined))
  await page.goto('/gifts')
  await page.getByRole('button', { name: 'Somebody’s' }).first().click()
  await expect(page.getByRole('dialog').getByText('2 files were deleted from the vault')).toBeVisible()
  await expect(page.getByRole('dialog').getByRole('button', { name: 'Pack it again' })).toHaveCount(0)
  expect(sent.some(f => f.command === 'package.get')).toBe(false)
})

test('the picker and the wrap page count the same, for a new one and for one that was sent', async ({ page }) => {
  // Three files lie in the folder by now; two of them were packed.
  const picks = [{ entry_id: 10, include: true, name: 'Films', path: '/Films', type: 'directory', files: 3, size_bytes: 119 * GB }]
  await console_(page, frame => (frame.command === 'package.get' ? got(pack(), picks, { added: 1, added_paths: ['Films/late.mkv'] }) : undefined))
  const inside = page.getByLabel('In this gift')
  const seen = page.getByLabel('What they will see')
  const wrap = (name: string) => page.getByRole('button', { name }).last().click()

  await page.goto('/gifts/new')
  await item(page, 'Photos').locator('input').click()
  await item(page, 'Photos').click()
  await item(page, 'IMG_0001.jpg').locator('input').click()
  await expect(inside.getByRole('status')).toContainText('2,999 files')
  const size = (await inside.getByRole('status').locator('span').last().textContent()) ?? ''
  await wrap('Wrap it up')
  await expect(seen.getByText('2,999 files').first()).toBeVisible()
  await expect(seen.getByText(size).first()).toBeVisible()

  await page.goto(`/gifts/${pack().id}`)
  await expect(inside.getByRole('status')).toContainText('2 files118 GB')
  await wrap('Review and save')
  await expect(seen.getByText('2 files').first()).toBeVisible()
  await page.getByRole('button', { name: 'Pick files' }).click()
  await inside.getByRole('button', { name: 'Take it in' }).click()
  await expect(inside.getByRole('status')).toContainText('3 files119 GB')
  await wrap('Review and save')
  await expect(seen.getByText('3 files').first()).toBeVisible()
})

test('without a vault to pick from it says so', async ({ page }) => {
  await console_(page, frame => (frame.command === 'storage.vault.list' ? { data: { vaults: [] } } : undefined))
  await page.goto('/gifts/new')
  await expect(page.getByText('There is no vault you can open')).toBeVisible()
})

test('the file browser starts one with what is selected', async ({ page }) => {
  await console_(page)
  await page.goto('/files/4')
  await page.getByText('notes.txt').click({ button: 'right' })
  await page.getByRole('menuitem', { name: 'New gift…' }).click()
  await expect(page).toHaveURL(/\/gifts\/new/)
  await expect(item(page, 'notes.txt').locator('input')).toBeChecked()
})

// ---- the recipient's page ----

const forRecipient = (over: Record<string, unknown> = {}) => ({
  name: 'Films from the old tapes', recipient: 'Alex', sender: 'Cooper', message: 'Everything I could save.', until: '2099-01-31T12:00:00Z',
  items: [{ name: 'Films', type: 'directory', files: 2, size_bytes: 118 * GB }, { name: ODD, type: 'file', files: 1, size_bytes: 52 * GB }],
  files: 3, size_bytes: 170 * GB, filename: 'Films from the old tapes.zip', download_path: `/download/package?t=${TOKEN}`, ...over,
})

// Somebody who has never been here: no session of any kind.
const visitor = async (page: Page, answer: (frame: Frame) => Answer) => {
  const sent: Frame[] = []
  await page.context().clearCookies()
  await page.routeWebSocket(url => url.pathname === '/ws/share', ws => {
    ws.onMessage(message => {
      const frame = JSON.parse(String(message)) as Frame
      sent.push(frame)
      ws.send(reply(frame, answer(frame)))
    })
  })
  return sent
}

test('the recipient sees what it is, who it is from, and one download', async ({ page }) => {
  const sent = await visitor(page, () => ({ data: { status: 'ready', package: forRecipient() } }))
  const requests: string[] = []
  page.on('request', request => requests.push(request.url()))
  await page.goto(`/gift#${TOKEN}`)
  await expect(page.getByRole('heading', { name: 'Films from the old tapes' })).toBeVisible()
  await expect(page.getByText('from Cooper')).toBeVisible()
  await expect(page.getByText(ODD)).toBeVisible()
  await expect(page.getByRole('link', { name: 'Download' })).toHaveAttribute('href', `/download/package?t=${TOKEN}`)
  expect(new Set(sent.map(f => f.command))).toEqual(new Set(['package.public.open']))
  expect(requests.filter(url => url.includes('vhs_'))).toEqual([])  // the token isn't in any address the server logs
})

test('an address is confirmed before anything is shown, once per tab', async ({ page }) => {
  let confirmed = false
  const sent = await visitor(page, frame => {
    if (frame.command === 'package.public.code') return { data: { challenge_id: 'c-1', session_token: 'vhss_one' } }
    if (frame.command === 'package.public.confirm') {
      if (frame.payload?.code !== '123456') return { error: 'That code isn’t right', code: 'package_code_refused' }
      confirmed = true
    }
    return confirmed && frame.payload?.session_token === 'vhss_one' ? { data: { status: 'ready', package: forRecipient() } } : { data: { status: 'email_required' } }
  })
  await page.goto(`/gift#${TOKEN}`)
  await page.getByLabel('Your email').fill('alex@example.com')
  await expect(page.getByText('Films from the old tapes')).toHaveCount(0)
  await page.getByRole('button', { name: 'Send me a code' }).click()
  await page.getByLabel('Code', { exact: true }).fill('999999')
  await page.getByRole('button', { name: 'Open it' }).click()
  await expect(page.getByText('That code isn’t right')).toBeVisible()
  await page.getByLabel('Code', { exact: true }).fill('123 456')
  await page.getByRole('button', { name: 'Open it' }).click()
  await expect(page.getByRole('heading', { name: 'Films from the old tapes' })).toBeVisible()
  expect(last(sent, 'package.public.confirm')).toEqual({ token: TOKEN, session_token: 'vhss_one', challenge_id: 'c-1', code: '123456' })
  await page.reload()
  await expect(page.getByRole('heading', { name: 'Films from the old tapes' })).toBeVisible()
})

test('one of a linked server is asked for by that server’s id', async ({ page }) => {
  let away = true
  const download_path = `/download/package?via=${HOME}&t=${TOKEN}`
  const sent = await visitor(page, () => (away ? { error: 'away', code: 'package_server_away' } : { data: { status: 'ready', package: forRecipient({ download_path }) } }))
  await page.goto(`/gift#${TOKEN}.${HOME}`)
  await expect(page.getByText('Your link still works')).toBeVisible()
  away = false
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByRole('link', { name: 'Download' })).toHaveAttribute('href', download_path)
  expect(last(sent, 'package.public.open')).toEqual({ token: TOKEN, via: HOME })
})

for (const [name, answer, text] of [
  ['one that is over says so', { error: 'gone', code: 'package_unavailable' }, 'This one isn’t available'],
  ['trouble offers to try again', { error: 'Too many requests', code: 'rate_limited' }, 'Try again'],
] as const)
  test(name, async ({ page }) => {
    await visitor(page, () => answer)
    await page.goto(`/gift#${TOKEN}`)
    await expect(page.getByText(text)).toBeVisible()
  })
