import { expect, test, type Page } from '@playwright/test'
import { NOW, OFFLINE, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// Uploading over names that are taken (web/src/features/files/upload/replace.ts), with the console socket and the upload
// lane scripted and no daemon. Offline only: VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/replace.spec.ts
// VAULTHALLA_E2E_SHOTS=<directory> saves each window there at desktop and phone width.

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const DAY = 86_400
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

const vault = {
  id: 5, name: 'Family', slug: 'family', fuse_name: null, effective_fuse_name: 'family', description: 'Films and photos',
  type: 'local', owner_id: 7, owner: 'e2e-user', quota: 0, is_active: true, created_at: iso(90 * DAY),
}

interface Stored {
  body: string
  modified: number | null // seconds
  stored: number
  earlier?: { body: string; stored: number }[]
  refusal?: string
  folder?: boolean
}
type Asked = { name: string; size_bytes: number; modified_at?: number | null; digest?: string }

// The daemon's side of fs.replace.check, as far as the window needs it.
const TRASH = { kept: 'trash', kept_seconds: DAY, low_space: false, ask: true, asks: true, may_keep_versions: true }
const server = (files: Record<string, Stored>, kept: Record<string, unknown> = TRASH) => {
  let ask = Boolean(kept.asks)
  let unasked: { vault_id: number; vault_name: string }[] = []
  const check = (asked: Asked) => {
    const there = files[asked.name]
    const base = {
      name: asked.name, there: 'nothing', content_version: null, size_bytes: null, stored_at: null, modified_at: null, may_replace: false,
      refusal: null, comparable: false, same: null, same_since: null, older: false, free_name: null,
    }
    if (!there) return base
    const contents = [{ body: there.body, stored: null as number | null }, ...(there.earlier ?? [])]
    const same = asked.digest ? contents.find(c => DIGESTS[c.body] === asked.digest) : undefined
    return {
      ...base, there: there.folder ? 'folder' : 'file', content_version: `"g-${asked.name}"`, size_bytes: there.body.length, stored_at: there.stored,
      modified_at: there.modified, may_replace: !there.refusal, refusal: there.refusal ?? null,
      comparable: contents.some(c => c.body.length === asked.size_bytes), same: same ? (same.stored ? 'earlier' : 'now') : null,
      same_since: same?.stored ?? null, older: Boolean(asked.modified_at && there.modified && asked.modified_at < there.modified),
      free_name: asked.name.replace(/(\.\w+)$/, ' (2)$1'),
    }
  }
  const answer = (frame: Frame): Answer | undefined => {
    switch (frame.command) {
      case 'meta.hello':
        return { data: { server: { name: 'vaulthalla' }, protocol: { version: 1 }, capabilities: ['http.upload.resumable'], commands: [] } }
      case 'storage.vault.list':
        return { data: { vaults: [vault] } }
      case 'storage.vault.get':
        return { data: { vault } }
      case 'fs.dir.list':
        return {
          data: {
            vault: 'Family', path: '/',
            files: Object.entries(files).map(([name, f], i) => ({
              id: i + 1, name, path: `/${name}`, type: f.folder ? 'directory' : 'file', size_bytes: f.body.length, updated_at: iso(DAY), mime_type: 'text/plain',
            })),
          },
        }
      case 'fs.replace.check':
        return { data: { files: (frame.payload?.files as Asked[]).map(check), ...kept } }
      case 'fs.replace.ask.get':
        return { data: { ask, vaults: unasked } }
      case 'fs.replace.ask.set':
        if (frame.payload?.vault_id) unasked = frame.payload.ask ? [] : [{ vault_id: Number(frame.payload.vault_id), vault_name: 'Family' }]
        else {
          ask = Boolean(frame.payload?.ask)
          if (ask) unasked = []
        }
        return { data: { ask: Boolean(frame.payload?.ask) } }
      case 'vault.recovery.update':
        kept = { ...kept, kept: 'version', may_keep_versions: false }
        return { data: { status: { vault_id: 5 } } }
      case 'auth.user.get':
        return { data: { user: { id: 7, name: 'e2e-user', email: 'e2e@example.test', is_active: true, is_protected: false, created_at: iso(90 * DAY), updated_at: iso(DAY), last_login: iso(3600), groups: [], vault_roles: [], global_vault_policies: null, admin_role: { id: 1, name: 'super_admin', description: 'Everything' } } } }
    }
    return undefined
  }
  return { answer }
}

// BLAKE2b-256 of the bodies that come twice (python3: hashlib.blake2b(body, digest_size=32)); Node has only BLAKE2b-512.
const DIGESTS: Record<string, string> = {
  'the plan as it was in May': '1db44f9db51a3784f22b66bc338751da88e6beb6c6107256e7e380d5c7fcffde',
  'the plan as it was in March': '962399e74ea4341308b92fc71de2e9a47e2948d7f228cde2e6b192ce3814e327',
}

type Sent = { files: Record<string, unknown>[] }

// /upload/sessions: takes everything at once. Records what each session asked for.
const uploads = async (page: Page) => {
  const sessions: Sent[] = []
  await page.route('**/upload/sessions**', async route => {
    const request = route.request()
    const url = new URL(request.url())
    if (request.method() === 'POST' && url.pathname === '/upload/sessions') {
      const body = request.postDataJSON() as Sent
      sessions.push(body)
      return route.fulfill({
        status: 201,
        json: {
          upload_id: `u${sessions.length}`, state: 'open', expires_at: null, part: { default_bytes: 1 << 20, min_bytes: 1, max_bytes: 1 << 24, max_in_flight: 2 },
          files: body.files.map(f => ({ file_id: f.file_id, path: f.path, size: f.size, state: 'receiving', received_bytes: 0, ranges: [], error: null })),
        },
      })
    }
    if (request.method() === 'PUT') return route.fulfill({ status: 200, json: {} })
    const session = sessions[sessions.length - 1]
    return route.fulfill({
      status: 200,
      json: {
        upload_id: `u${sessions.length}`, state: 'complete',
        files: session.files.map(f => ({ file_id: f.file_id, path: f.path, size: f.size, state: 'committed', received_bytes: f.size, ranges: [[0, f.size]], error: null })),
      },
    })
  })
  return sessions
}

const start = async (page: Page, files: Record<string, Stored>, kept?: Record<string, unknown>) => {
  const s = server(files, kept)
  const sent = await scriptWs(page, command => command !== 'auth.refresh', s.answer)
  const sessions = await uploads(page)
  await page.goto('/files/5')
  await expect(page.getByRole('option').first()).toBeVisible()
  return { sent, sessions }
}

// As a person choosing files, with dates of their own.
const choose = (page: Page, files: { name: string; body: string; modified: number }[]) =>
  page.evaluate(list => {
    const data = new DataTransfer()
    for (const f of list) data.items.add(new File([f.body], f.name, { type: 'text/plain', lastModified: f.modified * 1000 }))
    const input = document.querySelector('input[type=file]:not([webkitdirectory])') as HTMLInputElement
    input.files = data.files
    input.dispatchEvent(new Event('change', { bubbles: true }))
  }, files)

const dialog = (page: Page) => page.getByTestId('replace')
const uploaded = (page: Page) => expect(page.getByText(/uploaded to|Already here with the same content/)).toBeVisible()

const cancelled = async (page: Page) => {
  await expect(dialog(page)).toHaveCount(0)
  await expect(page.getByText('Cancelled')).toBeVisible()
}

const old: Stored = { body: 'the plan as it was in May', modified: NOW - 40 * DAY, stored: NOW - 39 * DAY }

test('one taken name: what is there, what comes, and Replace names the content it replaces', async ({ page }) => {
  const { sessions } = await start(page, { 'plan.txt': old })
  await choose(page, [{ name: 'plan.txt', body: 'the plan as it is now, longer', modified: NOW - DAY }])
  await expect(dialog(page)).toContainText('“plan.txt” is already here')
  await expect(dialog(page)).toContainText('The file here goes to the trash and can be restored for 24 hours.')
  await expect(dialog(page)).not.toContainText('Older')
  await shot(page, '10-replace-one')
  expect(sessions).toHaveLength(0)
  await dialog(page).getByRole('button', { name: 'Replace', exact: true }).click()
  await uploaded(page)
  expect(sessions).toHaveLength(1)
  expect(sessions[0].files).toEqual([
    { file_id: 'f0', path: '/plan.txt', size: 29, mime_type: 'text/plain', if_match: '"g-plan.txt"', confirmed: true, modified_at: NOW - DAY },
  ])
})

test('an older file is a warning, not a refusal; Keep both takes the free name', async ({ page }) => {
  const { sessions } = await start(page, { 'plan.txt': old })
  await choose(page, [{ name: 'plan.txt', body: 'the plan as it was in April, before', modified: NOW - 70 * DAY }])
  await expect(dialog(page)).toContainText('Older than the file here')
  await shot(page, '11-replace-older')
  await dialog(page).getByRole('button', { name: 'Keep both' }).click()
  await uploaded(page)
  expect(sessions[0].files[0]).toMatchObject({ path: '/plan (2).txt', duplicate_policy: 'reject' })
  expect(sessions[0].files[0]).not.toHaveProperty('if_match')
})

test('the same content as now has nothing to upload', async ({ page }) => {
  const { sessions } = await start(page, { 'plan.txt': old })
  await choose(page, [{ name: 'plan.txt', body: old.body, modified: NOW }])
  await expect(dialog(page)).toContainText('With the same content. There is nothing to upload.')
  await shot(page, '12-replace-same')
  await dialog(page).getByRole('button', { name: 'Done' }).click()
  await expect(page.getByText('Already here with the same content')).toBeVisible()
  expect(sessions).toHaveLength(0)
})

test('the content of an earlier version says from when it is', async ({ page }) => {
  await start(page, { 'plan.txt': { ...old, earlier: [{ body: 'the plan as it was in March', stored: NOW - 100 * DAY }] } })
  await choose(page, [{ name: 'plan.txt', body: 'the plan as it was in March', modified: NOW - 101 * DAY }])
  await expect(dialog(page)).toContainText('This is the version from ')
  await shot(page, '13-replace-earlier')
  await dialog(page).getByRole('button', { name: 'Cancel' }).click()
  await cancelled(page)
})

test('one answer for many files, and what can’t be replaced is kept beside it', async ({ page }) => {
  const { sessions } = await start(page, {
    'budget.txt': { body: 'numbers', modified: NOW - 3 * DAY, stored: NOW - 3 * DAY },
    'plan.txt': old,
    'notes.txt': { body: 'some notes', modified: null, stored: NOW - DAY },
    'letters.txt': { body: '', modified: null, stored: NOW - DAY, folder: true, refusal: 'a folder has this name' },
  })
  await choose(page, [
    { name: 'budget.txt', body: 'old numbers', modified: NOW - 9 * DAY },
    { name: 'plan.txt', body: old.body, modified: NOW },
    { name: 'notes.txt', body: 'some notes and more', modified: NOW - 300 * DAY },
    { name: 'letters.txt', body: 'dear all', modified: NOW },
    { name: 'new.txt', body: 'new', modified: NOW },
  ])
  await expect(dialog(page)).toContainText('4 files are already here')
  await expect(dialog(page)).toContainText('1 file has the same content as now')
  await expect(dialog(page)).toContainText('1 file is older than what is here.') // not notes.txt: its date isn't known
  await expect(dialog(page)).toContainText('1 other file is new here.')
  await shot(page, '14-replace-many')
  await dialog(page).getByRole('button', { name: 'Replace', exact: true }).click()
  await uploaded(page)
  expect(sessions[0].files.map(f => [f.path, f.if_match ?? null])).toEqual([
    ['/budget.txt', '"g-budget.txt"'],
    ['/notes.txt', '"g-notes.txt"'],
    ['/letters (2).txt', null],
    ['/new.txt', null],
  ])
})

test('who may not replace is offered to keep both; without a trash it says so', async ({ page }) => {
  await start(page, { 'plan.txt': { ...old, refusal: 'you may not replace this file' } })
  await choose(page, [{ name: 'plan.txt', body: 'mine', modified: NOW }])
  await expect(dialog(page)).toContainText('Can’t be replaced: you may not replace this file')
  await expect(dialog(page).getByRole('button', { name: 'Replace', exact: true })).toHaveCount(0)
  await shot(page, '15-replace-refused')
  await page.keyboard.press('Escape')
  await cancelled(page)
})

test('a vault without a trash warns that the file is gone for good', async ({ page }) => {
  const { sent } = await start(page, { 'plan.txt': old }, { ...TRASH, kept: 'nothing', kept_seconds: 0, asks: false, may_keep_versions: false })
  await choose(page, [{ name: 'plan.txt', body: 'mine', modified: NOW }])
  await expect(dialog(page)).toContainText('This vault has no trash: the file here is gone for good once replaced.')
  await expect(dialog(page).getByRole('button', { name: 'Replace and don’t ask me again', exact: true })).toHaveCount(0)
  await shot(page, '16-replace-no-trash')
  await dialog(page).getByRole('button', { name: 'Replace and don’t ask me again in this vault' }).click()
  await uploaded(page)
  expect(sent.filter(f => f.command === 'fs.replace.ask.set').map(f => f.payload)).toEqual([{ ask: false, vault_id: 5 }])
  await page.goto('/account')
  const vaults = page.getByTestId('unasked-vaults')
  await expect(vaults).toContainText('Family')
  await vaults.scrollIntoViewIfNeeded()
  await shot(page, '19-account-unasked')
  await vaults.getByRole('button', { name: 'Ask me again in Family' }).click()
  await expect(vaults).toHaveCount(0)
  expect(sent.filter(f => f.command === 'fs.replace.ask.set').at(-1)?.payload).toEqual({ ask: true, vault_id: 5 })
})

test('Replace and don’t ask me again replaces, and is remembered; the account can switch it back on', async ({ page }) => {
  const { sent, sessions } = await start(page, { 'plan.txt': old })
  await choose(page, [{ name: 'plan.txt', body: 'mine', modified: NOW }])
  await dialog(page).getByRole('button', { name: 'Replace and don’t ask me again', exact: true }).click()
  await uploaded(page)
  expect(sessions[0].files[0]).toMatchObject({ path: '/plan.txt', if_match: '"g-plan.txt"' })
  expect(sent.filter(f => f.command === 'fs.replace.ask.set').map(f => f.payload)).toEqual([{ ask: false }])
  await page.goto('/account')
  const choice = page.getByRole('switch', { name: 'Ask before an upload replaces a file' })
  await expect(choice).not.toBeChecked()
  await choice.click()
  await expect(choice).toBeChecked()
  await choice.scrollIntoViewIfNeeded()
  await shot(page, '18-account-uploads')
})

test('earlier versions can be switched on from the window', async ({ page }) => {
  const { sent } = await start(page, { 'plan.txt': old })
  await choose(page, [{ name: 'plan.txt', body: 'mine', modified: NOW }])
  await dialog(page).getByRole('button', { name: 'Keep earlier versions in this vault' }).click()
  await expect(dialog(page)).toContainText('The file here stays as an earlier version.')
  expect(sent.find(f => f.command === 'vault.recovery.update')?.payload).toEqual({ vault_id: 5, local_versioning: { enabled: true } })
})

test('a vault that keeps versions replaces without a question, and says what it did', async ({ page }) => {
  const { sessions } = await start(page, { 'plan.txt': old }, { ...TRASH, kept: 'version', kept_seconds: 0, ask: false, may_keep_versions: false })
  await choose(page, [{ name: 'plan.txt', body: 'the plan as it was in April, before', modified: NOW - 70 * DAY }])
  await uploaded(page)
  await expect(dialog(page)).toHaveCount(0)
  await expect(page.getByText('Replaced 1 file, and kept what was here as earlier versions. 1 file was older than what was here.')).toBeVisible()
  await shot(page, '17-replace-versions')
  expect(sessions[0].files[0]).toMatchObject({ path: '/plan.txt', if_match: '"g-plan.txt"' })
})

test('free names ask nothing', async ({ page }) => {
  const { sessions } = await start(page, { 'plan.txt': old })
  await choose(page, [{ name: 'new.txt', body: 'new', modified: NOW }])
  await uploaded(page)
  await expect(dialog(page)).toHaveCount(0)
  expect(sessions[0].files[0]).toMatchObject({ path: '/new.txt', duplicate_policy: 'reject' })
})
