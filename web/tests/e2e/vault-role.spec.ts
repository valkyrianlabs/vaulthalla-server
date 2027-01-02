import { expect, test, type Page } from '@playwright/test'
import { explicitSkipRequested } from './helpers/auth'
import { NOW, OFFLINE } from './helpers/scriptedWs'
import { openVault } from './fixtures/vaultServer'
import { FAILING, REASON, VAULTS, WELL, open, reached } from './fixtures/vaultRole'

// An account whose only access is a role on a vault: it is told whether that vault's syncs work, in Files and under /vaults, and is
// led nowhere it can't go. Only against a scripted server.
//
//     VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/vault-role.spec.ts
//     VAULTHALLA_E2E_SHOTS=<directory> keeps pictures.

test.skip(explicitSkipRequested() || !OFFLINE, 'a scripted server only')

const main = (page: Page) => page.getByRole('main')
const shot = async (page: Page, name: string) => {
  // Nothing makes the page wider than the window.
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0)
  if (!process.env.VAULTHALLA_E2E_SHOTS) return
  await page.waitForTimeout(700)
  await page.screenshot({ path: `${process.env.VAULTHALLA_E2E_SHOTS}/${name}.png`, animations: 'disabled' })
}

// What the folder's name has with a vault that syncs, it has beside the badge as well; and a single vault is named by the path alone.
test('a deep folder and a single vault leave the badge its place', async ({ page }) => {
  const last = page.getByRole('navigation', { name: 'Folder path' }).getByRole('button', { name: 'Second week' })
  for (const width of [1440, 1280, 1024, 768, 390]) {
    await page.setViewportSize({ width, height: 844 })
    const widths: number[] = []
    for (const vaults of [WELL, VAULTS]) {
      await open(page, '/files/4/Holidays/Mountains%20in%20the%20summer/Second%20week', { vaults })
      await expect(page.getByText('Cover.jpg')).toBeVisible()
      await expect(page.getByTestId('vault-sync-trouble')).toHaveCount(vaults === WELL ? 0 : 1)
      widths.push((await last.boundingBox())!.width)
    }
    expect(widths[1], `${width} wide`).toBeGreaterThanOrEqual(widths[0] - 1)
    await shot(page, `role-deep-${width}`)
  }
  await open(page, '/files/4', { vaults: VAULTS.slice(0, 1) })
  await expect(page.getByTestId('vault-sync-trouble')).toContainText('Sync failing')
  await expect(page.getByRole('navigation', { name: 'Folder path' })).toContainText('Photos')
  await shot(page, 'role-single-390')
})

for (const [width, height] of [[1440, 900], [390, 844]] as const)
  test.describe(`${width} wide`, () => {
    test.use({ viewport: { width, height } })

    test('Files says that the syncs of the vault fail and since when, with nothing to press', async ({ page }) => {
      await open(page, '/files/4')
      await expect(page.getByText('Cover.jpg')).toBeVisible()
      const trouble = page.getByTestId('vault-sync-trouble')
      await expect(trouble).toContainText(/Sync failing\s*Since .*\d/)
      await expect(trouble.getByRole('link')).toHaveCount(0)
      await shot(page, `role-files-${width}`)
    })

    test('the vault picker says it of each vault, and choosing one still opens it', async ({ page }) => {
      await open(page, '/files/6')
      await expect(page.getByText('Cover.jpg')).toBeVisible()
      // Nothing is known of this one's syncs.
      await expect(page.getByTestId('vault-sync-trouble')).toHaveCount(0)
      await main(page).getByRole('button', { name: 'Documents' }).first().click()
      const item = (name: string) => page.getByRole('menuitem', { name })
      await expect(item('Photos')).toContainText(/Sync failing\s*Since .*\d/)
      await expect(item('Family tapes')).toContainText(/Sync stops early\s*Since .*\d/)
      await expect(item('Documents')).toHaveText('Documents')
      await expect(page.getByRole('menu').getByRole('link')).toHaveCount(0)
      await shot(page, `role-picker-${width}`)
      await item('Family tapes').click()
      await expect(page).toHaveURL(/\/files\/5$/)
      await expect(page.getByTestId('vault-sync-trouble')).toContainText('Sync stops early')
    })

    test('/vaults lists the vaults it reaches, each opening in Files and nothing else', async ({ page }) => {
      await open(page, '/vaults')
      const rows = main(page).getByRole('listitem')
      await expect(rows).toHaveCount(4)
      const row = (name: string) => rows.filter({ hasText: name })
      await expect(row('Photos')).toContainText(/S3.*Sync failing\s*Since .*\d/)
      await expect(row('Family tapes')).toContainText('Sync stops early')
      await expect(row('Documents')).toContainText('Local disk')
      await expect(row('Documents')).not.toContainText(/Sync|Since/)
      // A role that doesn't list its files opens none.
      await expect(row('Archive of the studio')).toContainText('You can’t open its files')
      await expect(page.getByText('No vaults yet')).toHaveCount(0)
      const hrefs = await main(page).getByRole('link').evaluateAll(links => links.map(a => a.getAttribute('href')))
      expect(hrefs.sort()).toEqual(['/files/4', '/files/5', '/files/6'])
      await expect(main(page).getByRole('button')).toHaveCount(0)
      await shot(page, `role-vaults-${width}`)
      await row('Photos').getByRole('link', { name: 'Open in Files: Photos' }).click()
      await expect(page).toHaveURL(/\/files\/4$/)
    })
  })

test('/vaults says "No vaults yet" only to an account that reaches none', async ({ page }) => {
  await open(page, '/vaults', { vaults: [] })
  await expect(page.getByText('No vaults yet')).toBeVisible()
  await expect(main(page).getByRole('link')).toHaveCount(0)
})

test('an account that may view its own vaults and has none sees those a role opens', async ({ page }) => {
  await open(page, '/vaults', { role: ['admin.vaults.self.view'] })
  await expect(main(page).getByRole('listitem').filter({ hasText: 'Photos' })).toContainText('Sync failing')
  await expect(page.getByText('No vaults yet')).toHaveCount(0)
})

test('an account with the admin permission keeps its list, and in Files the badge leads to the runs with the reason', async ({ page }) => {
  const photos = reached(4, 'Photos', { sync_state: { ...FAILING, reason: REASON }, via: ['admin_policy'], manage: true })
  await open(page, '/vaults', { role: 'all', vaults: [photos], listed: [photos] })
  await expect(main(page).getByRole('table').getByRole('link', { name: 'Photos' })).toHaveAttribute('href', '/vaults/4')
  await page.goto('/files/4')
  const link = page.getByTestId('vault-sync-trouble').getByRole('link', { name: 'Sync failing' })
  await expect(link).toHaveAttribute('href', '/vaults/4/sync')
  await expect(link).toHaveAttribute('title', /Access Denied/)
})

test('Files says it when a sync starts to fail, and takes it back', async ({ page }) => {
  await page.clock.install({ time: NOW * 1000 })
  const { reach } = await open(page, '/files/4', { vaults: WELL })
  await expect(page.getByText('Cover.jpg')).toBeVisible()
  const trouble = page.getByTestId('vault-sync-trouble')
  await expect(trouble).toHaveCount(0)
  reach.vaults = VAULTS
  await page.clock.runFor(31_000)
  await expect(trouble).toContainText('Sync failing')
  reach.vaults = WELL
  await page.clock.runFor(31_000)
  await expect(trouble).toHaveCount(0)
})

test('a chart of nothing but zeros has three different labels', async ({ page }) => {
  const points = Array.from({ length: 48 }, (_, i) => ({ created_at: NOW - (47 - i) * 1800, value: 0, min: 0, avg: 0, max: 0 }))
  const stats = { scope: 'vault', vault_id: 4, window_hours: 24, checked_at: NOW, series: [{ key: 'retention_trash_bytes', label: 'Trash bytes', unit: 'bytes', snapshot_type: 'vault.retention', points }] }
  await openVault(page, { path: '/vaults/4#trends', also: { 'stats.vault.trends': { stats } } })
  const chart = page.getByTestId('vault-trends').getByRole('img', { name: /^In the trash/ })
  await expect(chart).toBeVisible()
  expect((await chart.locator('text').allTextContents()).filter(t => t.endsWith(' B'))).toEqual(['0 B', '1 B', '2 B'])
})
