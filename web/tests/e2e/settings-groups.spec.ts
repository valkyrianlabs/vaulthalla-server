import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { OFFLINE, scriptWs } from './helpers/scriptedWs'

// Settings (/settings, /settings/<group>): six groups, a search over every setting, one draft for all of them and a review
// before it is saved. settings.* is scripted, so nothing on a real server changes. Offline, with no daemon:
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/settings-groups.spec.ts
// VAULTHALLA_E2E_SHOTS=<directory> keeps pictures.

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const SHOTS = process.env.VAULTHALLA_E2E_SHOTS
const shot = async (page: Page, name: string) => {
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png`, animations: 'disabled' })
}

const levels = { console_log_level: 2, file_log_level: 1, subsystem_levels: { vaulthalla: 1, filesystem: 1, crypto: 2, cloud: 2, auth: 1, websocket: 2, http: 2, shell: 2, db: 2, sync: 2, thumb: 2, storage: 1, types: 2, runtime: 2 } }
const initial = {
  websocket_server: { enabled: true, host: '0.0.0.0', port: 36969, max_connections: 1024 },
  http_preview_server: { enabled: true, host: '0.0.0.0', port: 36970, max_connections: 512, max_preview_size_bytes: 200_000_000 },
  device_server: { remote: true, port: 36971 },
  s3_gateway: {
    enabled: true, host: '127.0.0.1', port: 39000, max_connections: 256, max_body_size_bytes: 5_000_000_000, require_sigv4: true, allow_path_style: true, allow_virtual_hosted_style: false,
    default_bucket_mode: 'local', default_api_exclusive: false, default_upstream_profile: '', reapply_upstream_profile_changes: true,
    multipart: { min_part_size_bytes: 5_000_000, abort_after_days: 7 },
    synthetic_local_request_cost_usd: { list: '0', head: '0', get: '0', put: '0', delete: '0', copy: '0', downloaded_gb: '0', uploaded_gb: '0' },
  },
  preview: {
    max_render_pixels: 50_000_000,
    media: { transcode: 'on_demand', hwaccel: 'auto', integrity: 'optimistic', remote: 'hydrate' },
    text: { max_edit_bytes: 2_097_152 },
    derive: { max_concurrency: 2, max_queue: 64, max_ram_bytes: 4_294_967_296, max_output_bytes: 2_147_483_648, max_cpu_seconds: 3600, wall_timeout_seconds: 7200, failure_ttl_hours: 24 },
  },
  caching: { max_size_bytes: 10_000_000_000, thumbnails: { formats: ['jpg', 'png', 'pdf'], sizes: [128, 256], expiry_days: 30 } },
  auth: {
    access_token_expiry_minutes: 60, refresh_token_expiry_days: 7,
    mfa: { policy: 'admins', admin_webauthn_only: false, admin_device_bound_only: false, recovery_cooldown_hours: 24, step_up_ttl_seconds: 300 },
    identity_check: { all_vaults: false, idle_seconds: 900 },
    webauthn: { rp_id: 'vault.example.com', rp_name: 'Vaulthalla', origins: ['https://vault.example.com'] },
  },
  sharing: { enabled: true, enable_anonymous: true, enable_email_validated: true, public_urls: ['https://files.example.com'], enable_max_share_bandwidth: false, max_share_bandwidth_volume_bytes: 3e12, max_share_bandwidth_period: '1d' },
  vaults: { retention_window: '30d', tpm_retention_window: '90d', s3: { default_remote_sync_strategy: 'hybrid', default_remote_conflict_policy: 'auto', tpm_retention_window: '365d' }, smart_versioning: { limit_gb: 20 } },
  sync: { event_audit_retention_days: 30, event_audit_max_entries: 10_000, worker_threads: 0, max_concurrent_passes: 4 },
  transfer: { max_file_bytes: 0, session_idle_ttl_hours: 24, session_max_age_hours: 168, max_session_files: 1000, max_parts_in_flight: 4, part_default_bytes: 64_000_000, part_min_bytes: 5_000_000, max_part_bytes: 512_000_000, commit_workers: 2 },
  discovery: { max_hops: 2, accept_max_hops: 4, price_max_hops: 4, price_autodiscovery: false, price_pair_max_hops: 2 },
  pricing: { enabled: true, source_policy: 'hosted', storage_rates_api: { base_url: 'https://prices.example.com', timeout_ms: 5000, signature_public_key_path: null, fallback_artifact_base_urls: [] } },
  stats_snapshots: { enabled: true, runtime_interval_seconds: 60, gauge_observation_interval_seconds: 5, vault_interval_seconds: 3600, retention_days: 30, rollup_5m_retention_days: 90, rollup_1h_retention_days: 365 },
  services: { db_sweeper: { sweep_interval_minutes: 30 }, connection_lifecycle_manager: { idle_timeout_minutes: 30, unauthenticated_timeout_seconds: 60, sweep_interval_seconds: 30 } },
  auditing: { audit_log: { retention_days: 90, rotate_max_size_bytes: 50_000_000, rotate_interval: '24h', compression: 'zstd', max_retained_logs_size_bytes: 1_000_000_000, strict_retention: false }, encryption_waivers: { retention_days: 365 }, files_trashed: { retention_days: 90 } },
  logging: { levels },
  database: { host: 'localhost', port: 5432, name: 'vaulthalla', user: 'vaulthalla', pool_size: 10 },
  email: { enabled: false },
  operator_emails: { enabled: false },
  dev: { enabled: false },
  brand_new: { some_limit: 5 },
}

type Doc = { [key: string]: unknown }
const merge = (doc: Doc, patch: Doc): Doc =>
  Object.entries(patch).reduce(
    (out, [k, v]) => ({ ...out, [k]: v && typeof v === 'object' && !Array.isArray(v) ? merge((doc[k] ?? {}) as Doc, v as Doc) : v }),
    doc,
  )

const script = async (page: Page, superAdmin = true) => {
  let settings: Doc = initial
  const sent = await scriptWs(page, c => /^(settings|share\.address|trash\.server)\./.test(c) || c === 'meta.hello', frame => {
    if (frame.command === 'meta.hello') return { data: { capabilities: ['settings.change'] } }
    if (frame.command === 'settings.get') return { data: { settings } }
    if (frame.command === 'settings.update') {
      settings = merge(settings, frame.payload as Doc)
      return { data: { settings } }
    }
    if (frame.command === 'share.address.suggestions') return { data: { addresses: [] } }
    if (frame.command === 'trash.server.get') return { data: { server: { keep: '24h', keep_seconds: 86_400, max_size: '5%', low_space: '10%', limit_bytes: 2e11, disk: null } } }
  }, { superAdmin })
  return { sent, updates: () => sent.filter(f => f.command === 'settings.update').map(f => f.payload) }
}
const bar = (page: Page) => page.getByTestId('settings-save-bar')
const rail = (page: Page) => page.getByRole('navigation', { name: 'Settings groups' })

test('the landing page has the six groups, and the search leads to a setting', async ({ page }) => {
  await script(page)
  await page.goto('/settings')
  for (const name of ['Network', 'Security and sharing', 'Storage', 'Connections', 'Monitoring', 'Advanced'])
    await expect(page.locator('main').getByRole('link', { name: new RegExp(`^${name}`) })).toBeVisible()
  await expect(page.getByRole('link', { name: /Change something step by step/ })).toHaveAttribute('href', '/settings/change')
  await shot(page, '1-landing')
  await page.getByRole('searchbox').fill('keep')
  await expect(page.getByRole('status').filter({ hasText: 'matches' })).toBeVisible()
  await shot(page, '3-search')

  // One behind "Advanced": it opens, and the field is marked and has the focus.
  await page.getByRole('searchbox').fill('pool size')
  await page.getByRole('link', { name: /^Connection pool size/ }).click()
  await expect(page).toHaveURL(/\/settings\/advanced#setting-database\.pool_size$/)
  const field = page.getByLabel('Connection pool size')
  await expect(field).toBeFocused()
  await expect(field).toBeInViewport()
  await expect(page.locator('[data-highlighted]')).toHaveCount(1)
  await shot(page, '6-highlighted')
  await expect(page.locator('[data-highlighted]')).toHaveCount(0)
  await page.goBack()
  await expect(page.getByRole('searchbox')).toHaveValue('pool size')
})

test('the limit for previews stands under Storage by its name', async ({ page }) => {
  await script(page)
  await page.goto('/settings/storage')
  const field = page.getByLabel('Largest picture to preview')
  await expect(field).toHaveValue(/^50[.,\s]?000[.,\s]?000$/)
  await field.scrollIntoViewIfNeeded()
  await shot(page, '7-previews')

  // What is nested under it has names, too, and says when it waits for a restart.
  const previews = page.locator('#preview')
  await expect(previews.getByLabel('Convert what a browser can’t play')).toBeVisible()
  await expect(previews.getByLabel('Largest text file to save')).toBeVisible()
  await previews.getByLabel('Files that are only in the cloud').selectOption('ranged')
  await expect(bar(page)).toContainText('1 needs a restart')
  for (const more of await previews.getByRole('button', { name: /^Advanced/ }).all()) await more.click()
  await expect(previews.getByLabel('Conversions at once')).toHaveValue('2')
  await shot(page, '8-previews-advanced')
})

test('links to the one long page still land', async ({ page }) => {
  await script(page)
  for (const [from, group] of [['pricing', 'connections'], ['trash', 'storage'], ['sharing', 'security'], ['auth', 'security'], ['s3_gateway', 'connections'], ['brand_new', 'advanced']]) {
    await page.goto(`/settings#${from}`)
    await expect(page).toHaveURL(new RegExp(`/settings/${group}#${from}$`))
    await expect(page.locator(`#${from}`)).toBeInViewport()
  }
  await expect(page.getByLabel('Some Limit')).toHaveValue('5')
})

test('one draft over the groups, a review, and only what changed is sent', async ({ page }) => {
  const { updates } = await script(page)
  await page.goto('/settings/network')
  await expect(page.locator('#websocket_server').getByLabel('Port')).toBeVisible()
  await expect(page.getByLabel('Max connections')).toHaveCount(0)
  await shot(page, '2-network')
  await page.locator('#websocket_server').getByLabel('Port').fill('40000')
  await expect(bar(page)).toContainText('1 unsaved change')
  await rail(page).getByRole('link', { name: 'Storage' }).click()
  await page.getByLabel('Cache size limit').fill('25')
  await page.locator('#sync').getByRole('button', { name: /^Advanced/ }).click()
  await page.locator('#sync').getByLabel('Keep at most').fill('20000')
  await expect(bar(page)).toContainText('3 unsaved changes · 1 needs a restart')
  for (const name of ['Network', 'Storage'])
    await expect(rail(page).getByRole('link', { name: new RegExp(`^${name}`) }).getByRole('img', { name: 'Has unsaved changes' })).toBeVisible()

  await rail(page).getByRole('link', { name: 'All settings' }).click()
  await expect(page.locator('main').getByRole('link', { name: /^Storage/ })).toContainText('2 unsaved')
  await page.locator('main').getByRole('link', { name: /^Storage/ }).click()
  // It holds a change, so it is open already.
  await expect(page.locator('#sync').getByLabel('Keep at most')).toHaveValue('20000')

  await bar(page).getByRole('button', { name: 'Review changes' }).click()
  const review = page.getByRole('dialog', { name: 'Review changes' })
  await expect(review.getByRole('listitem')).toHaveCount(3)
  await expect(review.getByRole('listitem').first()).toContainText('needs a restart')
  await expect(review.getByRole('listitem').filter({ hasText: 'Cache size limit' })).toContainText(/10 GB.*25 GB/)
  await expect(review).toContainText('sudo systemctl restart vaulthalla')
  await expect(review.getByRole('button', { name: 'Copy the command' })).toBeVisible()
  await shot(page, '4-review')
  expect(updates()).toHaveLength(0)
  await review.getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByText('Settings saved')).toBeVisible()
  await expect(bar(page)).toHaveCount(0)
  expect(updates()).toEqual([{ websocket_server: { port: 40000 }, caching: { max_size_bytes: 25e9 }, sync: { event_audit_max_entries: 20000 } }])
})

test('unsaved changes are still there after a visit to another page, and the sidebar counts them', async ({ page }) => {
  const { updates } = await script(page)
  await page.goto('/settings/storage')
  await page.getByLabel('Cache size limit').fill('25')
  await expect(bar(page)).toContainText('1 unsaved change')
  const entry = page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: /^Settings/ })
  await expect(entry).toContainText('1 unsaved change')
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Notifications' }).click()
  await expect(page).toHaveURL(/notifications$/)
  await expect(entry.getByTestId('nav-waiting')).toHaveText('1')
  await entry.click()
  await expect(page.locator('main').getByRole('link', { name: /^Storage/ })).toContainText('1 unsaved')
  await bar(page).getByRole('button', { name: 'Discard' }).click()
  await expect(entry.getByTestId('nav-waiting')).toHaveCount(0)
  expect(updates()).toHaveLength(0)
})

test('a wrong value is named with a way to it, and Discard drops everything', async ({ page }) => {
  const { updates } = await script(page)
  await page.goto('/settings/advanced')
  await page.locator('#database').getByLabel('Port').fill('99999999')
  await expect(bar(page).getByRole('button', { name: 'Save changes' })).toBeDisabled()
  await rail(page).getByRole('link', { name: 'Monitoring' }).click()
  await expect(page).toHaveURL(/monitoring$/)
  await bar(page).getByRole('link', { name: 'Port (Database)' }).click()
  await expect(page.locator('#database').getByLabel('Port')).toBeFocused()
  await bar(page).getByRole('button', { name: 'Discard' }).click()
  await expect(page.locator('#database').getByLabel('Port')).toHaveValue('5432')
  await expect(bar(page)).toHaveCount(0)
  expect(updates()).toHaveLength(0)
})

test('what may be empty or 0 is no mistake, and what waits for a restart says so', async ({ page }) => {
  const { updates } = await script(page)
  await page.goto('/settings/connections')
  await page.locator('#s3_gateway').getByRole('button', { name: /^Advanced/ }).click()
  await expect(page.locator('#s3_gateway').getByText('Required')).toHaveCount(0)
  await page.goto('/settings/advanced')
  const uploads = page.locator('#transfer')
  await expect(uploads.getByLabel('Largest file')).toHaveValue('')
  await expect(uploads.getByText('Enter a size')).toHaveCount(0)
  await uploads.getByLabel('Largest file').fill('2')
  await uploads.getByRole('button', { name: /^Advanced/ }).click()
  await uploads.getByLabel('Files finished at once').fill('3')
  await expect(bar(page)).toContainText('2 unsaved changes · 1 needs a restart')
  await bar(page).getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByText('Settings saved')).toBeVisible()
  expect(updates()).toEqual([{ transfer: { max_file_bytes: 2e9, commit_workers: 3 } }])
})

for (const size of [{ width: 1440, height: 900 }, { width: 390, height: 844 }])
  test(`"Settings saved" does not lie on the next Save changes (${size.width})`, async ({ page }) => {
    await script(page)
    await page.setViewportSize(size)
    await page.goto('/settings/storage')
    await page.getByLabel('Cache size limit').fill('25')
    await bar(page).getByRole('button', { name: 'Save changes' }).click()
    const toast = page.locator('[data-sonner-toast]').filter({ hasText: 'Settings saved' })
    await expect(toast).toBeVisible()
    await page.getByLabel('Cache size limit').fill('26')
    await expect(bar(page)).toContainText('1 unsaved change')
    await expect
      .poll(async () => {
        const [t, b] = [await toast.boundingBox(), await bar(page).boundingBox()]
        return !!t && !!b && t.y + t.height <= b.y
      })
      .toBe(true)
  })

test('on a phone the groups are tabs, and nothing runs past the edge', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await script(page)
  const fits = () => page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)
  await page.goto('/settings')
  await expect(page.getByRole('searchbox')).toBeVisible()
  await shot(page, '5-landing-390')
  expect(await fits()).toBe(true)
  await page.goto('/settings/monitoring')
  await expect(rail(page).getByRole('link', { name: 'Monitoring' })).toBeInViewport()
  await page.getByLabel('Keep snapshots for').fill('31')
  await expect(bar(page)).toBeVisible()
  await shot(page, '7-monitoring-390')
  expect(await fits()).toBe(true)
})

test('only super admins see them', async ({ page }) => {
  const { sent } = await script(page, false)
  for (const path of ['/settings', '/settings/storage']) {
    await page.goto(path)
    await expect(page.getByText('You don\'t have access to this')).toBeVisible()
  }
  expect(sent.filter(f => f.command === 'settings.get')).toHaveLength(0)
})
