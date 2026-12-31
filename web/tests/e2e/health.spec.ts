import { expect, test, type Page } from '@playwright/test'
import { authenticateAndSaveState, authStatePath, explicitSkipRequested } from './helpers/auth'
import { NOW, OFFLINE, count, scriptWs, type Answer, type Frame } from './helpers/scriptedWs'

// The health overview: its headline, the seven checks, what needs attention (design/health/findings.md §11), the inspector,
// the pinned trends, a server that goes away and a phone. Everything it reads is scripted on the console socket. Offline, with
// no daemon:
//   VAULTHALLA_E2E_OFFLINE=1 pnpm exec playwright test tests/e2e/health.spec.ts
// VAULTHALLA_E2E_SHOTS=<directory> keeps pictures.

test.skip(explicitSkipRequested(), 'VAULTHALLA_E2E_SKIP set')
test.use({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, ...(OFFLINE ? {} : { storageState: authStatePath }) })
test.beforeAll(async ({ browser }) => {
  if (!OFFLINE) await authenticateAndSaveState(browser)
})

const VIEW = ['admin.stats.view']
const MANAGE = ['admin.stats.view', 'admin.stats.manage']
// A super admin is told by these three.
const ADMIN = [...MANAGE, 'admin.identities.admins.delete', 'admin.vaults.admin.remove', 'admin.keys.encryption.rotate']
type Obj = Record<string, unknown>

// --- what the server says

const m = (key: string, label: string, value: string, numeric: number | null = null, unit: string | null = null) => ({ key, label, value, unit, tone: 'healthy', numeric_value: numeric, numeric_unit: null })
const card = (id: string, title: string, severity: string, metrics: Obj[] = []) => ({
  id: `system.${id}`, section_id: 'x', title, description: '', href: '/health', variant: 'tiles', size: '2x1', severity,
  available: true, unavailable_reason: null, summary: '', metrics, warnings: [], errors: [], checked_at: NOW,
})
const cards = (over: Record<string, string> = {}, sessions = 6) =>
  [
    card('health', 'System health', 'info', [m('services', 'Services', '37/37', 37), m('protocols', 'Protocols', 'Ready')]),
    card('threadpools', 'Thread pools', 'healthy', [m('pressure', 'Pressure', 'normal'), m('queue', 'Queue', '0', 0)]),
    card('connections', 'Connections', 'healthy', [m('sessions', 'Sessions', String(sessions), sessions)]),
    card('trends', 'Trends', 'info'),
    card('fuse', 'Filesystem operations', 'healthy', [m('ops', 'Ops', '184,201', 184201), m('alertable_errors', 'Errors', '0', 0), m('avg_latency', 'Avg latency', '0.42 ms', 0.42, 'ms')]),
    card('fs_cache', 'File cache', 'healthy', [m('requests', 'Requests', '91,022', 91022)]),
    card('http_cache', 'Preview cache', 'info', [m('requests', 'Requests', '0', 0)]),
    card('storage', 'Storage', 'healthy', [m('vaults', 'Vaults', '13', 13), m('s3', 'S3', '9', 9), m('local', 'Local', '4', 4)]),
    card('retention', 'Retention', 'healthy'),
    card('db', 'Database', 'healthy', [m('connections', 'Connections', '10', 10), m('max_connections', 'Max', '100', 100), m('cache_hit', 'Cache hit', '99.1%', 0.991)]),
    card('operations', 'Operations', 'healthy', [m('pending', 'Pending', '0', 0), m('in_progress', 'In progress', '2', 2), m('failed_24h', 'Failed', '0', 0)]),
    card('pricing_budget', 'Budget', 'info', [m('active_policies', 'Policies', '0', 0), m('monthly_spend', 'Month', '$4.18', 4.18)]),
    ...['alerts', 'vaults', 'catalog', 'overrides', 'providers'].map(id => card(`pricing_${id}`, id, 'healthy')),
  ].map(c => ({ ...c, severity: over[c.id as string] ?? c.severity }))

const wave = (base: number, swing: number, seed: number) =>
  Array.from({ length: 288 }, (_, i) => ({
    created_at: NOW - 86_400 + i * 300,
    value: Math.max(0, base + swing * (Math.sin((i + seed * 31) / 21) * 0.6 + Math.sin((i * 1.7 + seed * 13) / 7) * 0.25 + Math.sin(i * seed) * 0.12)),
  }))
const series = [
  { key: 'connections_active_ws', label: 'Console sessions', unit: 'count', points: wave(6, 4, 1).map(p => ({ ...p, value: Math.round(p.value) })) },
  { key: 'fuse_latency_avg_ms', label: 'Filesystem latency', unit: 'ms', points: wave(0.42, 0.2, 2) },
  // The rate has climbed since the finding opened.
  { key: 'fuse_error_rate', label: 'Failed filesystem operations', unit: 'ratio', points: wave(0.004, 0.003, 3).map((p, i) => ({ ...p, value: p.value + Math.max(0, i - 200) * 0.0005 })) },
  { key: 'db_connections_total', label: 'Database connections', unit: 'count', points: wave(10, 3, 4).map(p => ({ ...p, value: Math.round(p.value) })) },
  // A gap: the server was off for two hours.
  { key: 'operations_in_progress', label: 'Operations in progress', unit: 'count', points: wave(1.6, 2, 5).filter((_, i) => i < 150 || i > 174).map(p => ({ ...p, value: Math.round(p.value) })) },
  { key: 'db_size_bytes', label: 'Database size', unit: 'bytes', points: wave(8.2e8, 4e6, 6) },
]

const remedy = (href: string, label: string) => ({ id: 'open', label, kind: 'open', href, command: null, payload: null, effect: null })
const mark = (cls: string, over: Obj = {}) => ({ class: cls, subject: '', state: 'acknowledged', severity: 'error', set_by: 1, set_by_name: 'cooper', set_at: NOW - 600, expires_at: null, note: null, ...over })
const finding = (cls: string, over: Obj = {}) => ({
  class: cls, subject: '', card_id: cls.split('.').slice(0, 2).join('.'), severity: 'warning', title: 'Card', class_title: cls, message: `${cls} is raised.`,
  href: '/health', metric_key: null, notifies: true, state: 'active', mark: null, remedies: [], ...over,
})

const FUSE = 'system.fuse.error_rate_high'
const fuse = finding(FUSE, {
  severity: 'error',
  class_title: 'Files can’t be read or written',
  message: '4.8% of filesystem operations failed in the last hour, mostly EIO.',
  href: '/health/filesystem',
  metric_key: 'alertable_error_rate',
  remedies: [remedy('/health/filesystem', 'Open the filesystem'), { id: 'log', label: 'Read the log', kind: 'shell', href: null, command: null, payload: null, effect: null, shell: 'journalctl -u vaulthalla --since "1 hour ago"' }],
  evidence: [{ rule: 'fuse.error_rate', label: 'Failed filesystem operations', metric_key: 'alertable_error_rate', value: 0.048, unit: 'ratio', comparison: 'gt', threshold: 0.02, window_seconds: 3600, observed_at: NOW, text: '' }],
  subjects: [
    { kind: 'errno', id: 'EIO', name: null, reason: null, detail: '412 operations, mostly reads', at: null },
    { kind: 'vault', id: '4', name: 'Photos', reason: null, detail: 'The bucket answered 503 to 38 requests', at: NOW - 240 },
  ],
  opened_at: NOW - 6 * 3600,
  opened_count_7d: 3,
  explanation: {
    meaning: 'Programs that use the mounted vaults are getting errors.',
    causes: ['A bucket is not answering.', 'The disk that holds the cache is failing.'],
    try: ['Look at the vault named above first.', 'Read the log for the first error.'],
  },
})
const database = finding('system.db.pool_saturated', { class_title: 'Database pool is full', message: 'All 16 database connections are in use.', metric_key: 'connections', state: 'acknowledged', mark: mark('system.db.pool_saturated', { note: 'Looking at it after the backup.' }), remedies: [remedy('/health/runtime#connections', 'Open connections')] })
const syncFailing = finding('system.storage.sync_failing', { class_title: 'A vault is not syncing', message: 'Photos hasn’t reached its bucket since this morning.', opened_at: NOW - 4 * 3600, remedies: [remedy('/vaults/4', 'Open the vault')] })
const queue = finding('system.operations.stalled', { class_title: 'Operations are stuck', message: '4 file operations haven’t moved for 20 minutes.', opened_at: NOW - 1500, metric_key: 'stalled' })
const budget = finding('system.pricing_budget.near', { class_title: 'Budget nearly used', message: '92% of this month’s budget is used.', opened_at: NOW - 86_400 })
const silenced = finding('system.pricing_alerts.open', { class_title: 'Cost warnings', message: '2 budget warnings are open.', state: 'silenced', mark: mark('system.pricing_alerts.open', { state: 'silenced', severity: 'warning', set_by_name: 'ana', expires_at: NOW + 86_400 }) })
const retention = mark('system.retention.overdue', { state: 'silenced', severity: 'warning', set_at: NOW - 3 * 86_400, note: 'Retention runs weekly here.' })
const catalog = [{ class: 'system.retention.overdue', card_id: 'system.retention', title: 'Retention overdue', max_severity: 'warning', notifies: true, remedies: [] }]

interface State {
  findings: Obj[]
  silences: Obj[]
  sessions: number
  layout: Obj
  down: boolean
  hold: boolean
  trends: boolean
}

const start = async (page: Page, role: string[], over: Partial<State> = {}, path = '/health') => {
  const state: State = { findings: [], silences: [], sessions: 6, layout: {}, down: false, hold: false, trends: true, ...over }
  const sockets: { push: (command: string, data: unknown) => void; close: () => void }[] = []
  const manage = role.includes('admin.stats.manage')

  const health = () => {
    const n = (severity: string, unattended = false) => state.findings.filter(f => f.severity === severity && (!unattended || f.state === 'active')).length
    return {
      overall_status: n('error') ? 'error' : n('warning') ? 'warning' : 'info',
      error_count: n('error'), warning_count: n('warning'), unattended_error_count: n('error', true), unattended_warning_count: n('warning', true),
      checked_at: Math.floor(Date.now() / 1000), findings: state.findings, silences: state.silences, can_manage: manage, catalog,
    }
  }
  const set = (cls: unknown, change: (f: Obj) => Obj) => {
    state.findings = state.findings.map(f => (f.class === cls ? change(f) : f))
  }
  const preferences = () => ({ id: null, user_id: 7, preference_key: 'dashboard.home', layout: state.layout, created_at: null, updated_at: null, exists: true })

  const answer = (frame: Frame): Answer | undefined => {
    const p = frame.payload ?? {}
    switch (frame.command) {
      case 'meta.hello':
        return { data: { server: { name: 'vaulthalla', version: '1.45.0' }, protocol: { version: 3, min: 1, max: 3 }, capabilities: ['health.findings', 'health.push', 'health.evidence'], commands: [], contract: { contract_version: 3, contract_hash: 'x', ws_hash: 'x', models_hash: 'x' } } }
      case 'health.subscribe':
        return { data: { revision: 1 } }
      case 'health.unsubscribe':
        return { data: { subscribed: false } }
      case 'health.findings.list':
        return { data: { health: health() } }
      case 'stats.dashboard.severity':
        return { data: { stats: health() } }
      case 'stats.dashboard.overview': {
        if (state.hold) return { hold: true }
        const raised = Object.fromEntries(state.findings.map(f => [f.card_id as string, f.severity as string]))
        return { data: { stats: { ...health(), attention: [], sections: [], cards: cards(raised, state.sessions) } } }
      }
      case 'stats.system.trends':
        if (state.hold) return { hold: true }
        return state.trends ? { data: { stats: { window_hours: 24, checked_at: NOW, series } } } : { error: 'No snapshots', code: 'unavailable' }
      case 'trash.server.get':
        return { data: { server: { keep: '24h', keep_seconds: 86_400, max_size: '5%', low_space: '10%', limit_bytes: 2e11, disk: { size_bytes: 1.0e12, used_bytes: 4.92e11, free_bytes: 5.08e11 } } } }
      case 'dashboard.preferences.get':
        return { data: { preferences: preferences() } }
      case 'dashboard.preferences.update':
        state.layout = p.layout as Obj
        return { data: { preferences: preferences() } }
      case 'health.finding.acknowledge':
        set(p.class, f => ({ ...f, state: 'acknowledged', mark: mark(String(p.class), { set_at: NOW }) }))
        return { data: { health: health() } }
      case 'health.finding.silence':
        set(p.class, f => ({ ...f, state: 'silenced', mark: mark(String(p.class), { state: 'silenced', set_at: NOW, expires_at: p.for_seconds ? NOW + Number(p.for_seconds) : null, note: p.note ?? null }) }))
        return { data: { health: health() } }
      case 'health.finding.unsilence': {
        const before = state.silences.length
        state.silences = state.silences.filter(s => s.class !== p.class)
        if (state.silences.length === before) set(p.class, f => ({ ...f, state: 'active', mark: null }))
        return { data: { health: health() } }
      }
      default:
        return undefined
    }
  }
  const OWNED = /^(meta\.hello|health\.|stats\.|trash\.server\.get|dashboard\.preferences\.)/
  const sent = await scriptWs(page, c => OWNED.test(c), answer, {
    superAdmin: role,
    down: () => state.down,
    onSocket: (push, close) => sockets.push({ push, close }),
  })
  await page.goto(path)
  // The server tells that something changed, and the console asks what.
  const change = async (next: Partial<State>) => {
    Object.assign(state, next)
    for (const s of sockets) s.push('health.changed', { revision: Date.now(), ...health() })
  }
  const stop = () => {
    state.down = true
    sockets.forEach(s => s.close())
  }
  return { sent, state, change, stop }
}

const SHOTS = process.env.VAULTHALLA_E2E_SHOTS
// Every picture also proves that nothing makes the page wider than the window.
const shoot = async (page: Page, name: string) => {
  for (const [label, width, height] of [['1280', 1280, 900], ['390', 390, 844]] as const) {
    await page.setViewportSize({ width, height })
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0)
    if (SHOTS) {
      await page.waitForTimeout(500)
      await page.screenshot({ path: `${SHOTS}/${name}-${label}.png`, animations: 'disabled' })
    }
  }
  await page.setViewportSize({ width: 1280, height: 900 })
}

const header = (page: Page) => page.getByTestId('health-header')
const check = (page: Page, id: string) => page.locator(`[data-testid="health-check"][data-check="${id}"]`)
const row = (page: Page, cls: string) => page.locator(`[data-testid="health-finding"][data-class="${cls}"]`)
const silence = (page: Page, cls: string) => page.locator(`[data-testid="health-silence"][data-class="${cls}"]`)
const inspector = (page: Page) => page.getByTestId('health-inspector')
const inspected = (page: Page) => new URL(page.url()).searchParams.get('finding')

// --- the page

test('a quiet server: the answer, seven checks with their facts, and nothing else', async ({ page }) => {
  await start(page, ADMIN)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/All is well/)
  await expect(header(page)).toHaveAttribute('data-state', 'healthy')
  await expect(header(page)).toContainText('Version 1.45.0')
  await expect(page.getByTestId('health-live')).toHaveAttribute('data-live', 'true')
  await expect(page.locator('#health-attention')).toHaveCount(0)
  await expect(page.locator('#health-silenced')).toHaveCount(0)

  await expect(page.getByTestId('health-check')).toHaveCount(7)
  const states = { runtime: 'healthy', filesystem: 'healthy', storage: 'healthy', database: 'healthy', operations: 'healthy', sync: 'healthy', cost: 'idle' }
  for (const [id, state] of Object.entries(states)) await expect(check(page, id)).toHaveAttribute('data-state', state)
  await expect(check(page, 'runtime')).toContainText('37 of 37 services running')
  await expect(check(page, 'storage')).toContainText(/free of/)
  await expect(check(page, 'database')).toContainText('99.1% of reads came from cache')
  await expect(check(page, 'database').getByRole('link')).toHaveAttribute('href', '/health/storage#database')
  await expect(check(page, 'cost')).toContainText('No budget is set')
  await expect(check(page, 'filesystem').getByRole('img', { name: /last 24 hours/ })).toBeVisible()
  await shoot(page, '01-quiet')
})

test('an account that is no super admin has no link to the costs', async ({ page }) => {
  await start(page, VIEW)
  await expect(check(page, 'cost')).toHaveAttribute('data-state', 'idle')
  await expect(check(page, 'cost').getByRole('link')).toHaveCount(0)
})

test('one finding leads the page and its check', async ({ page }) => {
  await start(page, ADMIN, { findings: [fuse] })
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/1 thing needs attention/)
  await expect(header(page)).toHaveAttribute('data-state', 'critical')
  await expect(row(page, FUSE)).toContainText('Open since')
  await expect(check(page, 'filesystem')).toHaveAttribute('data-state', 'critical')
  await expect(check(page, 'filesystem').getByTestId('check-fact')).toHaveText(/4\.8% of filesystem operations failed/)
  await expect(page.getByRole('link', { name: 'System health: 1 error' })).toBeVisible()
  await shoot(page, '02-one-finding')
})

test('three findings are shown, worst first, and the rest are behind a count', async ({ page }) => {
  await start(page, ADMIN, { findings: [syncFailing, queue, budget, database, fuse] })
  await expect(page.getByTestId('health-finding')).toHaveCount(3)
  await expect(page.getByTestId('health-finding').first()).toHaveAttribute('data-class', FUSE)
  // Failing sync is the Sync check's, not the storage check's.
  await expect(check(page, 'sync')).toHaveAttribute('data-state', 'warning')
  await expect(check(page, 'storage')).toHaveAttribute('data-state', 'healthy')
  await shoot(page, '03-many-findings')
  const more = page.getByRole('button', { name: 'Show 2 more' })
  await expect(more).toHaveAttribute('aria-expanded', 'false')
  await more.click()
  await expect(page.getByTestId('health-finding')).toHaveCount(5)
  await page.getByRole('button', { name: 'Show fewer' }).click()
  await expect(page.getByTestId('health-finding')).toHaveCount(3)
})

test('acknowledge, silence and turn back on, for an account that may', async ({ page }) => {
  const { sent } = await start(page, MANAGE, { findings: [fuse, database, silenced], silences: [retention] })
  await expect(row(page, 'system.db.pool_saturated').getByTestId('health-finding-state')).toHaveText(/Acknowledged by cooper/)
  await expect(row(page, silenced.class as string)).toHaveCount(0)

  const first = row(page, FUSE)
  await expect(first.getByRole('link', { name: 'Open the filesystem' })).toHaveAttribute('href', '/health/filesystem')
  await expect(row(page, 'system.db.pool_saturated').getByRole('button', { name: 'Acknowledge' })).toHaveCount(0)
  await first.getByRole('button', { name: 'Acknowledge' }).click()
  await expect(first.getByTestId('health-finding-state')).toHaveText(/Acknowledged by cooper/)
  expect(sent.find(f => f.command === 'health.finding.acknowledge')?.payload).toEqual({ class: FUSE })
  await expect(page.getByRole('link', { name: /all acknowledged or silenced/ })).toBeVisible()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/Nothing new/)

  await row(page, 'system.db.pool_saturated').getByRole('button', { name: 'Silence…' }).click()
  const dialog = page.getByTestId('health-silence-dialog')
  await expect(dialog.getByLabel('For how long')).toHaveValue('day')
  await dialog.getByLabel('For how long').selectOption({ label: '7 days' })
  await dialog.getByLabel('Note (optional)').fill('x'.repeat(501))
  await expect(dialog.getByRole('button', { name: 'Silence' })).toBeDisabled()
  await dialog.getByLabel('Note (optional)').fill('  Known: pool resized on Monday.  ')
  await dialog.getByRole('button', { name: 'Silence' }).click()
  await expect(dialog).toHaveCount(0)
  expect(sent.find(f => f.command === 'health.finding.silence')?.payload).toEqual({ class: 'system.db.pool_saturated', for_seconds: 604_800, note: 'Known: pool resized on Monday.' })
  // It is told to be quiet, not solved.
  await expect(page.locator('[data-testid="health-finding"][data-state="resolved"]')).toHaveCount(0)

  await page.locator('#health-silenced summary').click()
  await expect(silence(page, 'system.db.pool_saturated')).toContainText('Note: Known: pool resized on Monday.')
  await expect(silence(page, silenced.class as string)).toContainText(/Silenced by ana until /)
  await expect(silence(page, silenced.class as string)).toContainText('Active now')
  await expect(silence(page, 'system.retention.overdue')).toContainText('Not active now')
  await page.locator('#health-silenced').scrollIntoViewIfNeeded()
  await shoot(page, '04-silenced')
  await silence(page, 'system.retention.overdue').getByRole('button', { name: 'Turn back on' }).click()
  await expect(silence(page, 'system.retention.overdue')).toHaveCount(0)
  expect(sent.find(f => f.command === 'health.finding.unsilence')?.payload).toEqual({ class: 'system.retention.overdue' })
  expect(count(sent, 'health.subscribe')).toBeGreaterThan(0)
})

test('an account that may only view sees the states and no controls', async ({ page }) => {
  await start(page, VIEW, { findings: [fuse, database], silences: [retention] })
  await expect(row(page, 'system.db.pool_saturated').getByTestId('health-finding-state')).toHaveText(/Acknowledged by cooper/)
  await expect(page.locator('#health-attention').getByRole('button', { name: /Acknowledge|Silence|Turn back on/ })).toHaveCount(0)
  await page.locator('#health-silenced summary').click()
  await expect(page.locator('#health-silenced').getByRole('button')).toHaveCount(0)
  await row(page, FUSE).locator('[data-finding-title]').click()
  await expect(inspector(page)).toBeVisible()
  await expect(inspector(page).getByRole('button', { name: /Acknowledge|Silence/ })).toHaveCount(0)
})

test('the inspector says what, since when, by which rule and what to do; Escape and Back close it', async ({ page }) => {
  const { sent } = await start(page, MANAGE, { findings: [fuse, queue] })
  await row(page, FUSE).locator('[data-finding-title]').click()
  const panel = inspector(page)
  await expect(panel).toBeFocused()
  expect(inspected(page)).toBe(FUSE)
  await expect(panel.getByRole('heading', { level: 2 })).toHaveText('Files can’t be read or written')
  await expect(panel).toContainText(/Open since .* · opened 3 times in 7 days/)
  await expect(panel.getByTestId('inspector-evidence')).toContainText('4.8%')
  await expect(panel.getByTestId('inspector-evidence')).toContainText('reported above 2%')
  await expect(panel.getByTestId('inspector-chart')).toContainText('reported above 2%')
  await expect(panel.getByTestId('inspector-chart')).toContainText(/opened /)
  await expect(panel.getByTestId('inspector-subjects').getByRole('link', { name: 'Photos' })).toHaveAttribute('href', '/vaults/4')
  await expect(panel).toContainText('Read the log for the first error.')
  await expect(panel).toContainText('journalctl -u vaulthalla')
  // The title that flew here is gone, and the one it became is there.
  await expect(page.getByText('Files can’t be read or written', { exact: true })).toHaveCount(2)
  await shoot(page, '05-inspector')

  // The silence dialog is above it and takes Escape first.
  await panel.getByRole('button', { name: 'Silence…' }).click()
  await expect(page.getByTestId('health-silence-dialog')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('health-silence-dialog')).toHaveCount(0)
  await expect(panel).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(panel).toHaveCount(0)
  await expect.poll(() => inspected(page)).toBe(null)
  await expect(row(page, FUSE).getByRole('button').first()).toBeFocused()

  await row(page, FUSE).locator('[data-finding-title]').click()
  await expect(panel).toBeVisible()
  await page.goBack()
  await expect(panel).toHaveCount(0)
  await expect(header(page)).toBeVisible()
  expect(count(sent, 'health.finding.silence')).toBe(0)
})

test('a link opens the inspector; without evidence it shows what there is, and one that cleared says so', async ({ page }) => {
  const plain = { ...database, state: 'active', mark: null, message: 'All 16 database connections are in use.' }
  const { change } = await start(page, VIEW, { findings: [plain] }, `/health?finding=${plain.class}`)
  const panel = inspector(page)
  await expect(panel.getByRole('heading', { level: 2 })).toHaveText('Database pool is full')
  // The card's own reading of the metric, and no heading for what the server didn't send.
  await expect(panel.getByTestId('inspector-evidence')).toContainText('10')
  await expect(panel).not.toContainText(/What it is about|Common causes|What you can do|Open since|supplied|no data/i)
  await shoot(page, '06-inspector-older-server')
  await change({ findings: [] })
  await expect(panel).toContainText('The server doesn’t report this any more.')
  await page.keyboard.press('Escape')
  await expect(panel).toHaveCount(0)
  expect(new URL(page.url()).pathname).toBe('/health')
})

test('a finding that clears draws its check, says when, and gives its space back', async ({ page }) => {
  const { change } = await start(page, MANAGE, { findings: [fuse, queue] })
  await expect(row(page, FUSE)).toBeVisible()
  await change({ findings: [queue] })
  await expect(row(page, FUSE)).toHaveAttribute('data-state', 'resolved')
  await expect(row(page, FUSE)).toContainText(/Resolved at .*It was open for/)
  await shoot(page, '07-resolved')
  await expect(row(page, FUSE)).toHaveCount(0)
  await expect(row(page, 'system.operations.stalled')).toBeVisible()
})

test('a figure rolls when the server reports another one, not when it is asked again', async ({ page }) => {
  await page.addInitScript(() => {
    const w = window as unknown as { rolled: number }
    w.rolled = 0
    new MutationObserver(list => list.forEach(e => e.addedNodes.forEach(n => n instanceof Element && (n.matches('[data-rolling]') || n.querySelector('[data-rolling]')) && w.rolled++))).observe(document, { childList: true, subtree: true })
  })
  const { sent, change } = await start(page, VIEW)
  const figure = check(page, 'runtime').getByTestId('check-figure')
  await expect(figure).toHaveText('6 sessions')
  const asked = count(sent, 'stats.dashboard.overview')
  await change({})
  await expect.poll(() => count(sent, 'stats.dashboard.overview')).toBeGreaterThan(asked)
  await expect(figure).toHaveText('6 sessions')
  expect(await page.evaluate(() => (window as unknown as { rolled: number }).rolled)).toBe(0)
  await change({ sessions: 7 })
  await expect(figure).toHaveText('7 sessions')
  await expect(figure.locator('[data-rolling="up"]')).toHaveCount(1)
})

test('pins: at most three, kept on the account; a card layout from before is ignored', async ({ page }) => {
  const { sent, state } = await start(page, VIEW, { layout: { cards: [{ id: 'system.health', size: '4x1', variant: 'hero', visible: true, order: 0 }] } })
  await expect(page.getByTestId('health-pin')).toHaveCount(0)
  await page.getByRole('button', { name: 'Pin a trend' }).click()
  const dialog = page.getByTestId('health-pin-dialog')
  for (const name of ['Database size', 'Console sessions', 'Filesystem latency']) await dialog.getByRole('checkbox', { name: new RegExp(name) }).click()
  await expect(dialog.getByRole('checkbox', { name: /Database connections/ })).toBeDisabled()
  await expect(dialog.getByRole('status')).toHaveText('Unpin one to choose another.')
  await shoot(page, '08-pin-dialog')
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('health-pin')).toHaveCount(3)
  await expect.poll(() => state.layout).toEqual({
    cards: ['db_size_bytes', 'connections_active_ws', 'fuse_latency_avg_ms'].map((id, order) => ({ id, variant: 'trend', order })),
  })
  await page.locator('#health-pins').evaluate(el => el.scrollIntoView({ block: 'center' }))
  if (SHOTS) await page.locator('section', { has: page.locator('#health-pins') }).screenshot({ path: `${SHOTS}/09-pinned-section.png`, animations: 'disabled' })
  await shoot(page, '09-pinned')
  await page.reload()
  await expect(page.getByTestId('health-pin')).toHaveCount(3)
  await page.getByRole('button', { name: 'Unpin Database size' }).click()
  await expect(page.getByTestId('health-pin')).toHaveCount(2)
  expect(sent.filter(f => f.command === 'dashboard.preferences.update')).toHaveLength(4)
})

test('a server that goes away: the last readings stay, nothing claims to be healthy, and nothing loops', async ({ page }) => {
  const { stop, state } = await start(page, ADMIN, { findings: [queue] })
  await expect(check(page, 'runtime')).toHaveAttribute('data-state', 'healthy')
  await expect(page.getByTestId('health-live').locator('.animate-live')).toHaveCount(1)
  stop()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/Can’t reach the server/)
  await expect(header(page)).toHaveAttribute('data-state', 'unknown')
  await expect(page.getByTestId('health-live')).toHaveText(/Last reading/)
  await expect(page.getByTestId('health-live').locator('.animate-live')).toHaveCount(0)
  await expect(page.locator('[data-testid="health-check"][data-state="unknown"]')).toHaveCount(7)
  await expect(check(page, 'runtime')).toContainText('37 of 37 services running')
  // Not told as solved, either.
  await expect(page.locator('[data-testid="health-finding"][data-state="resolved"]')).toHaveCount(0)
  await shoot(page, '10-unreachable')
  state.down = false
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/1 thing needs attention/, { timeout: 30_000 })
})

test('the rows hold their place while the readings are on their way', async ({ page }) => {
  const { state } = await start(page, ADMIN, { hold: true })
  await expect(page.locator('[data-testid="health-check"][data-state="loading"]')).toHaveCount(7)
  await expect(page.locator('main')).not.toContainText(/checking/i)
  const tops = () => page.getByTestId('health-check').evaluateAll(rows => rows.map(r => Math.round(r.getBoundingClientRect().top)))
  const before = await tops()
  await shoot(page, '00-loading')
  state.hold = false
  await page.reload()
  await expect(check(page, 'cost')).toHaveAttribute('data-state', 'idle')
  expect(await tops()).toEqual(before)
})

test('the header folds into a bar on scroll, also with reduced motion', async ({ page }) => {
  await start(page, ADMIN, { findings: [fuse, syncFailing, queue] })
  await expect(page.getByTestId('health-finding')).toHaveCount(3)
  const p = () => header(page).evaluate(el => Number(el.style.getPropertyValue('--p')))
  await expect.poll(p).toBe(0)
  await page.mouse.move(600, 600)
  await page.mouse.wheel(0, 300)
  await expect.poll(p).toBe(1)
  // Under the top bar, 64 px of it left.
  await expect.poll(() => header(page).evaluate(el => Math.round(el.getBoundingClientRect().bottom))).toBe(120)
  await shoot(page, '11-scrolled')
})

test('reduced motion: nothing loops and the inspector is just there', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await start(page, ADMIN, { findings: [fuse] })
  await expect(header(page)).toHaveAttribute('data-state', 'critical')
  await expect.poll(() => page.evaluate(() => document.getAnimations().filter(a => a.effect?.getTiming().iterations === Infinity).length)).toBe(0)
  await row(page, FUSE).locator('[data-finding-title]').click()
  await expect(inspector(page)).toBeVisible()
  await expect(page.getByText('Files can’t be read or written', { exact: true })).toHaveCount(2)
})
