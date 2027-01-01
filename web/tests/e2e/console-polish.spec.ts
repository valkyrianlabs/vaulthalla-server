import { expect, test, type Page } from '@playwright/test'
import { NOW, OFFLINE, scriptWs, type Frame } from './helpers/scriptedWs'

// What the shared parts promise on every page: nothing out of reach on a phone, no status by colour alone, and motion that
// shows where something went. The console socket is scripted, every name is made up. Offline only:
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/console-polish.spec.ts

test.skip(!OFFLINE, 'every answer is scripted: run with VAULTHALLA_E2E_OFFLINE=1')

const iso = (ago: number) => new Date((NOW - ago) * 1000).toISOString()
const PHONE = { width: 390, height: 844 }

const vault = {
  id: 5, name: 'Family', slug: 'family', fuse_name: null, effective_fuse_name: 'family', description: '', type: 'local', owner_id: 7,
  owner: 'e2e-user', quota: 0, is_active: true, created_at: iso(86_400),
}
const file = (id: number, name: string, mime_type: string) => ({
  id, name, path: `/${name}`, type: 'file', size_bytes: 2000 * id, mime_type, created_at: iso(900), updated_at: iso(900),
})
const conflict = (id: number, name: string, ago: number) => ({
  id, vault_id: 5, vault_name: 'Family', file_id: id, path: `/Photos/${name}`, mime_type: 'text/plain', detected_at: iso(ago), recorded_at: iso(ago),
  local: { size_bytes: 10, modified_at: iso(ago), content_hash: 'a', type: 'text/plain', encrypted: false, etag: null },
  remote: { size_bytes: 12, modified_at: iso(ago), content_hash: 'b', type: 'text/plain', encrypted: false, etag: 'e' },
})

const start = (page: Page, conflicts = [conflict(1, 'a.txt', 60), conflict(2, 'b.txt', 7200), conflict(3, 'c.txt', 90_000)]) =>
  scriptWs(
    page,
    command => /^(storage\.vault\.list|fs\.dir\.list|sync\.conflicts\.|meta\.hello)/.test(command),
    (frame: Frame) => {
      if (frame.command === 'storage.vault.list') return { data: { vaults: [vault] } }
      if (frame.command === 'fs.dir.list')
        return { data: { vault: 'Family', path: '/', entry: null, files: [file(1, 'Harbour.jpg', 'image/jpeg'), file(2, 'Notes.txt', 'text/plain')] } }
      if (frame.command === 'sync.conflicts.list') return { data: { conflicts, limit: 200 } }
      if (frame.command === 'sync.conflicts.summary')
        return { data: { total: conflicts.length, vaults: [{ vault_id: 5, vault_name: 'Family', count: conflicts.length }] } }
      return undefined
    },
    { superAdmin: true },
  )

test('files on a phone: every action of a selection, and the way out of it, can be reached', async ({ page }) => {
  await page.setViewportSize(PHONE)
  await start(page)
  await page.goto('/files/5')
  await page.getByRole('option', { name: /Notes/ }).click({ position: { x: 300, y: 10 } })
  await expect(page.getByText('1 selected')).toBeVisible()
  for (const name of ['Download', 'Rename', 'Move', 'Copy', 'Delete', 'Clear selection'])
    await page.getByRole('button', { name, exact: true }).click({ trial: true })
  await page.getByRole('button', { name: 'Clear selection' }).click()
  await expect(page.getByText('1 selected')).toBeHidden()
})

test('files on a phone: the folder can be filtered', async ({ page }) => {
  await page.setViewportSize(PHONE)
  await start(page)
  await page.goto('/files/5')
  await expect(page.getByRole('option')).toHaveCount(2)
  await page.getByRole('button', { name: 'Filter', exact: true }).click()
  await page.keyboard.type('har')
  await expect(page.getByRole('option')).toHaveCount(1)
  await page.getByRole('button', { name: 'Close the filter' }).click()
  await expect(page.getByRole('option')).toHaveCount(2)
})

test('a thumbnail that can’t be fetched leaves the file’s own icon', async ({ page }) => {
  await page.route(/\/preview/, route => route.fulfill({ status: 404 }))
  await start(page)
  await page.goto('/files/5')
  await expect(page.getByRole('option', { name: /Harbour/ })).toBeVisible()
  await expect(page.getByRole('listbox').locator('img')).toHaveCount(0)
  await expect(page.getByRole('option', { name: /Harbour/ }).locator('svg').first()).toBeVisible()
})

test('sync conflicts: the page doesn’t scroll sideways on a phone, and the count carries a sign', async ({ page }) => {
  await page.setViewportSize(PHONE)
  await start(page)
  await page.goto('/sync-conflicts')
  await expect(page.getByRole('row')).toHaveCount(4)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(PHONE.width)
  const button = page.getByTestId('sync-conflicts-button')
  await expect(button).toContainText('3')
  await expect(button.locator('svg')).toHaveCount(2)
})

// The animations the rows ran while `act` changed the list.
const moved = async (page: Page, act: () => Promise<unknown>) => {
  await page.evaluate(() => {
    const seen: string[] = []
    ;(window as unknown as { moved: string[] }).moved = seen
    const animate = Element.prototype.animate
    Element.prototype.animate = function (...args) {
      seen.push(JSON.stringify(args[0]))
      return animate.apply(this, args)
    }
  })
  await act()
  await page.waitForTimeout(100)
  return page.evaluate(() => (window as unknown as { moved: string[] }).moved)
}
const sort = (page: Page) => page.getByRole('columnheader', { name: 'File' }).getByRole('button').click()

test('a list that is sorted shows its rows changing places', async ({ page }) => {
  await start(page)
  await page.goto('/sync-conflicts')
  await expect(page.getByRole('row')).toHaveCount(4)
  await sort(page) // newest first is also a, b, c: nothing moves
  const seen = await moved(page, () => sort(page))
  expect(seen).toHaveLength(2) // the one in the middle stays
  expect(seen.join()).toContain('translateY')
})

test('reduced motion: rows are in their new places at once', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await start(page)
  await page.goto('/sync-conflicts')
  await expect(page.getByRole('row')).toHaveCount(4)
  expect(await moved(page, () => sort(page).then(() => sort(page)))).toEqual([])
})

test('a provider credential that is saved stays open and says so on its button', async ({ page }) => {
  const credential = {
    api_key_id: 9, user_id: 7, name: 'Archive', provider: 'Wasabi', access_key: 'AK', region: 'auto', endpoint: 'https://s3.example.com', created_at: iso(900),
  }
  await scriptWs(
    page,
    command => /^(storage\.(vault\.list|api[kK]ey\.)|meta\.hello)/.test(command),
    frame => {
      if (frame.command === 'storage.vault.list') return { data: { vaults: [vault] } }
      if (frame.command === 'storage.apiKey.list') return { data: { keys: [credential] } }
      if (frame.command === 'storage.apiKey.update') Object.assign(credential, frame.payload)
      return /^storage\.apiKey\.(get|update)$/.test(frame.command) ? { data: { api_key: credential } } : undefined
    },
    { superAdmin: 'all' },
  )
  await page.goto('/credentials/9')
  const save = page.getByRole('button', { name: 'Save changes' })
  await expect(save).toBeDisabled()
  await page.getByLabel('Name').fill('Archive 2')
  await save.click()
  await expect(page.getByText('Saved', { exact: true })).toBeVisible()
  await expect(page).toHaveURL(/\/credentials\/9$/)
  await expect(page.getByRole('link', { name: 'Provider credentials' }).first()).toBeVisible()
})
