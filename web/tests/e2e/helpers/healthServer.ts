import { expect, type Page } from '@playwright/test'
import { DETAILS, EVENTS, RUN_EVENTS, TRASH } from './healthDetails'
import { NOW, scriptWs, type Answer, type Frame, type ScriptedRole } from './scriptedWs'

// A scripted server for the Health pages: its cards, trends, findings, detail readings and events. health.spec.ts proves the
// overview with it, health-pages.spec.ts the detail pages, the trend explorer and the header.

export const VIEW = ['admin.stats.view']
export const MANAGE = ['admin.stats.view', 'admin.stats.manage']
// A super admin is told by these three.
export const ADMIN = [...MANAGE, 'admin.identities.admins.delete', 'admin.vaults.admin.remove', 'admin.keys.encryption.rotate']
type Obj = Record<string, unknown>

// --- what the server says

export const m = (key: string, label: string, value: string, numeric: number | null = null, unit: string | null = null) => ({ key, label, value, unit, tone: 'healthy', numeric_value: numeric, numeric_unit: null })
export const card = (id: string, title: string, severity: string, metrics: Obj[] = []) => ({
  id: `system.${id}`, section_id: 'x', title, description: '', href: '/health', variant: 'tiles', size: '2x1', severity,
  available: true, unavailable_reason: null, summary: '', metrics, warnings: [], errors: [], checked_at: NOW,
})
// `stalled`: uploads that don't move, which count neither as running nor as waiting.
export const cards = (over: Record<string, string> = {}, sessions = 6, stalled = 0) =>
  [
    card('health', 'System health', 'info', [m('services', 'Services', '37/37', 37), m('protocols', 'Protocols', '4/4'), m('deps', 'Deps', '10/10')]),
    card('threadpools', 'Thread pools', 'healthy', [m('pressure', 'Pressure', 'normal'), m('queue', 'Queue', '3', 3), m('pools', 'Pools', '6', 6), m('workers', 'Workers', '54', 54)]),
    card('connections', 'Connections', 'healthy', [m('sessions', 'Sessions', String(sessions), sessions), m('human', 'Human', '3', 3), m('share', 'Share', '1', 1), m('device', 'Device', '2', 2), m('unauthenticated', 'Unauth', '0', 0)]),
    card('trends', 'Trends', 'info'),
    card('fuse', 'Filesystem operations', 'healthy', [m('ops', 'Ops', '184,201', 184201), m('alertable_errors', 'Errors', '0', 0), over['system.fuse'] === 'error' ? m('alertable_error_rate', 'Errors 1h', '4.8%', 0.048) : m('alertable_error_rate', 'Errors 1h', '0.00%', 0), m('total_errors', 'Raw', '2,321', 2321), m('avg_latency', 'Avg latency', '0.42 ms', 0.42, 'ms')]),
    card('fs_cache', 'File cache', 'healthy', [m('requests', 'Requests', '91,022', 91022), m('used', 'Used', '2.6 GB', 2.6e9)]),
    card('http_cache', 'Preview cache', 'info', [m('requests', 'Requests', '0', 0)]),
    card('storage', 'Storage', 'healthy', [m('vaults', 'Vaults', '13', 13), m('s3', 'S3', '9', 9), m('local', 'Local', '4', 4), m('inactive', 'Inactive', '1', 1)]),
    card('retention', 'Retention', 'healthy', [m('trash', 'Trash', '412', 412), m('overdue', 'Overdue', '0', 0), m('trash_bytes', 'Trash Bytes', '41 GB', 4.1e10), m('cache_bytes', 'Cache', '2.6 GB', 2.6e9)]),
    card('db', 'Database', 'healthy', [m('connections', 'Connections', '10', 10), m('max_connections', 'Max', '100', 100), m('cache_hit', 'Cache hit', '99.1%', 0.991), m('size', 'Size', '820 MB', 8.2e8, 'bytes'), m('oldest_tx', 'Oldest', '400 ms', 0.4), m('deadlocks', 'Deadlocks', '0', 0)]),
    card('operations', 'Operations', 'healthy', [m('pending', 'Pending', '0', 0), m('in_progress', 'In progress', stalled ? '0' : '2', stalled ? 0 : 2), m('stalled', 'Stalled', String(stalled), stalled), m('stalled_uploads', 'Stalled uploads', String(stalled), stalled), m('failed_24h', 'Failed', '0', 0), m('active_uploads', 'Uploads', '1', 1)]),
    card('pricing_budget', 'Budget', 'info', [m('active_policies', 'Policies', '0', 0), m('monthly_spend', 'Month', '$4.18', 4.18)]),
    ...['alerts', 'vaults', 'catalog', 'overrides', 'providers'].map(id => card(`pricing_${id}`, id, 'healthy')),
  ].map(c => ({ ...c, severity: over[c.id as string] ?? c.severity }))

// `window_hours` back from now: a sample every five minutes, hourly beyond a week, as the server keeps them.
const wave = (hours: number, base: number, swing: number, seed: number) => {
  const step = hours <= 168 ? 300 : 3600
  const n = Math.round((hours * 3600) / step)
  return Array.from({ length: n }, (_, i) => {
    // The same moment has the same value in every window.
    const k = Math.round((NOW - (n - 1 - i) * step) / 300) % 100_000
    return { created_at: NOW - (n - 1 - i) * step, value: Math.max(0, base + swing * (Math.sin((k + seed * 31) / 21) * 0.6 + Math.sin((k * 1.7 + seed * 13) / 7) * 0.25 + Math.sin(k * seed) * 0.12)) }
  })
}
const round = (points: { created_at: number; value: number }[]) => points.map(p => ({ ...p, value: Math.round(p.value) }))
// A gap: the server was off for two hours.
const off = (points: { created_at: number; value: number }[]) => points.filter(p => p.created_at < NOW - 11.5 * 3600 || p.created_at > NOW - 9.5 * 3600)
// A series this server has only recorded for twelve days.
const young = (points: { created_at: number; value: number }[]) => points.filter(p => p.created_at > NOW - 12 * 86_400)
const series = (hours: number) =>
  [
    ['connections_active_ws', 'Active websocket sessions', 'count', 'system.connections', round(wave(hours, 6, 4, 1))],
    ['connections_unauthenticated', 'Unauthenticated sessions', 'count', 'system.connections', round(wave(hours, 0.2, 0.9, 11))],
    ['threadpool_queue_depth', 'Aggregate queue depth', 'count', 'system.threadpools', round(wave(hours, 2, 5, 8))],
    ['threadpool_pressure', 'Aggregate pressure', 'ratio', 'system.threadpools', wave(hours, 0.1, 0.2, 8)],
    ['fuse_ops_per_second', 'FUSE ops/sec', 'ops/s', 'system.fuse', off(wave(hours, 2.6, 2.2, 9))],
    ['fuse_latency_avg_ms', 'FUSE latency', 'ms', 'system.fuse', off(wave(hours, 0.42, 0.2, 2))],
    // The rate has climbed since the finding opened.
    ['fuse_error_rate', 'FUSE alertable error rate', 'ratio', 'system.fuse', off(wave(hours, 0.004, 0.003, 3)).map(p => ({ ...p, value: p.value + Math.max(0, p.created_at - (NOW - 7 * 3600)) * 0.0000017 }))],
    ['fuse_read_bytes_per_second', 'FUSE read bytes/sec', 'bytes/s', 'system.fuse', off(wave(hours, 2.4e6, 3e6, 10))],
    ['fuse_write_bytes_per_second', 'FUSE write bytes/sec', 'bytes/s', 'system.fuse', off(wave(hours, 6e5, 9e5, 12))],
    ['fs_cache_hit_rate', 'FS cache hit rate', 'ratio', 'system.cache', wave(hours, 0.95, 0.05, 13).map(p => ({ ...p, value: Math.min(1, p.value) }))],
    ['db_connections_total', 'DB connections', 'count', 'system.db', round(wave(hours, 10, 3, 4))],
    ['db_cache_hit_ratio', 'DB cache hit rate', 'ratio', 'system.db', wave(hours, 0.56, 0.12, 14)],
    ['db_oldest_transaction_age_seconds', 'DB oldest transaction', 'seconds', 'system.db', wave(hours, 0.6, 1.2, 15)],
    ['db_size_bytes', 'Database size', 'bytes', 'system.db', young(wave(hours, 8.2e8, 4e6, 6))],
    ['operations_in_progress', 'In-progress operations', 'count', 'system.operations', off(round(wave(hours, 1.6, 2, 5)))],
    ['operations_pending', 'Queued operations', 'count', 'system.operations', round(wave(hours, 0.4, 2, 16))],
    ['operations_failed_24h', 'Failed operations 24h', 'count', 'system.operations', round(wave(hours, 0, 0.4, 17))],
    ['retention_trash_bytes', 'Trash bytes', 'bytes', 'system.retention', wave(hours, 4.1e10, 6e9, 18)],
    ['retention_cache_bytes', 'Cache bytes', 'bytes', 'system.retention', wave(hours, 2.6e9, 5e8, 19)],
    ['storage_vaults_total', 'Vaults', 'count', 'system.storage', wave(hours, 13, 0, 20)],
  ].map(([key, label, unit, snapshot_type, points]) => ({ key, label, unit, snapshot_type, points }))

// What capability health.drilldown adds: the range behind each value, except where the rollups didn't keep it (the first eight
// hours of a day here), and how many operations failed in each point's time, a total without a range.
type Point = { created_at: number; value: number }
const ranged = (points: Point[], unit: unknown) =>
  points.map((p, i) => {
    const kept = p.created_at > NOW - 16 * 3600
    const [down, up] = [0.75 - (i % 7) * 0.05, 1.3 + (i % 5) * 0.12]
    const whole = (n: number) => (unit === 'count' ? Math.round(n) : n)
    return { ...p, min: kept ? whole(p.value * down) : null, avg: kept ? p.value : null, max: kept ? whole(p.value * up) : null }
  })
const FAILED_AT: [number, number][] = [[2.1, 3], [2.1, 1], [6.4, 2], [15, 1]]
const drilldownSeries = (hours: number) => [
  ...series(hours).map(s => ({ ...s, points: ranged(s.points as Point[], s.unit) })),
  {
    key: 'operations_failed', label: 'Failed operations', unit: 'count', snapshot_type: 'system.operations',
    points: wave(hours, 0, 0, 1).map(p => ({
      created_at: p.created_at, min: null, avg: null, max: null,
      value: FAILED_AT.reduce((n, [ago, failed]) => (p.created_at >= NOW - ago * 3600 && p.created_at - (hours <= 168 ? 300 : 3600) < NOW - ago * 3600 ? n + failed : n), 0),
    })),
  },
]

const youngSeries = () =>
  drilldownSeries(24).map(s => ({ ...s, points: [{ created_at: NOW + 200, value: s.key === 'operations_failed' ? 10 : 0.3, min: null, avg: null, max: null }] }))

export const remedy = (href: string, label: string) => ({ id: 'open', label, kind: 'open', href, command: null, payload: null, effect: null })
export const mark = (cls: string, over: Obj = {}) => ({ class: cls, subject: '', state: 'acknowledged', severity: 'error', set_by: 1, set_by_name: 'cooper', set_at: NOW - 600, expires_at: null, note: null, ...over })
export const finding = (cls: string, over: Obj = {}) => ({
  class: cls, subject: '', card_id: cls.split('.').slice(0, 2).join('.'), severity: 'warning', title: 'Card', class_title: cls, message: `${cls} is raised.`,
  href: '/health', metric_key: null, notifies: true, state: 'active', mark: null, remedies: [], ...over,
})

export const FUSE = 'system.fuse.error_rate_high'
export const fuse = finding(FUSE, {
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
// What failed, each with its record (health.drilldown). The last one is older than the list of the latest failures reaches.
export const failures = finding('system.operations.failed_recent', {
  class_title: 'Operations failed in the last day',
  message: '3 operations or uploads failed in the last 24 hours.',
  metric_key: 'failed_24h',
  opened_at: NOW - 6 * 3600,
  evidence: [{ rule: 'operations.failed', label: 'Failed operations and uploads', metric_key: 'failed_24h', value: 3, unit: 'count', comparison: 'gt', threshold: 0, window_seconds: 86_400, observed_at: NOW, text: '' }],
  subjects: [
    { kind: 'operation', id: 'operation', name: 'move', reason: 'failed', detail: 'The destination already has a file with this name', at: NOW - 2.1 * 3600, record_id: '412' },
    { kind: 'operation', id: 'share_upload', name: 'upload', reason: 'failed', detail: 'The visitor’s connection was lost', at: NOW - 6.4 * 3600, record_id: '9f1c' },
    { kind: 'operation', id: 'operation', name: 'copy', reason: 'failed', detail: 'No space left on device', at: NOW - 15 * 3600, record_id: '377' },
  ],
})
export const RECENT = {
  'stats.system.operations': {
    ...DETAILS['stats.system.operations'],
    failed_operations_24h: 3,
    recent_operation_errors: [
      { source: 'operation', id: '415', operation: 'copy', status: 'cancelled', target: '', path: '/Family tapes/1994/Christmas morning.mkv', error: null, occurred_at: NOW - 3600 },
      { source: 'operation', id: '412', operation: 'move', status: 'error', target: '', path: '/Photos/2026/12/IMG_4410.HEIC', error: 'The destination already has a file with this name', occurred_at: NOW - Math.round(2.1 * 3600) },
      { source: 'share_upload', id: '9f1c', operation: 'upload', status: 'error', target: '', path: '/Inbox/scan.pdf', error: 'The visitor’s connection was lost', occurred_at: NOW - Math.round(6.4 * 3600) },
    ],
  },
}
export const database = finding('system.db.pool_saturated', { class_title: 'Database pool is full', message: 'All 16 database connections are in use.', metric_key: 'connections', state: 'acknowledged', mark: mark('system.db.pool_saturated', { note: 'Looking at it after the backup.' }), remedies: [remedy('/health/runtime#connections', 'Open connections')] })
export const syncFailing = finding('system.storage.sync_failing', { class_title: 'A vault is not syncing', message: 'Photos hasn’t reached its bucket since this morning.', opened_at: NOW - 4 * 3600, remedies: [remedy('/vaults/4', 'Open the vault')] })
export const queue = finding('system.operations.stalled', { class_title: 'Operations are stuck', message: '4 file operations haven’t moved for 20 minutes.', opened_at: NOW - 1500, metric_key: 'stalled' })
export const budget = finding('system.pricing_budget.near', { class_title: 'Budget nearly used', message: '92% of this month’s budget is used.', opened_at: NOW - 86_400 })
export const silenced = finding('system.pricing_alerts.open', { class_title: 'Cost warnings', message: '2 budget warnings are open.', state: 'silenced', mark: mark('system.pricing_alerts.open', { state: 'silenced', severity: 'warning', set_by_name: 'ana', expires_at: NOW + 86_400 }) })
export const retention = mark('system.retention.overdue', { state: 'silenced', severity: 'warning', set_at: NOW - 3 * 86_400, note: 'Retention runs weekly here.' })
const catalog = [{ class: 'system.retention.overdue', card_id: 'system.retention', title: 'Retention overdue', max_severity: 'warning', notifies: true, remedies: [] }]

// A vault as storage.vault.list has it; 7 is who is signed in.
export const vault = (id: number, name: string, owner_id = 7) => ({ id, name, slug: `v${id}`, fuse_name: null, effective_fuse_name: name, description: '', type: 's3', owner_id, quota: 0, is_active: true, created_at: '2026-01-01T00:00:00Z' })

interface State {
  findings: Obj[]
  silences: Obj[]
  sessions: number
  layout: Obj
  down: boolean
  hold: boolean
  trends: boolean
  // Whether this server has health.events.list.
  events: boolean
  // Whether it has capability health.drilldown.
  drilldown: boolean
  // The server started minutes ago: one reading of every series, of a step that ends after now.
  young: boolean
  // Uploads that don't move.
  stalled: number
  // What health.events.list tells besides, and the kinds it leaves out for this account.
  changes: Obj[]
  omitted: string[]
  // The vaults this account may open.
  vaults: Obj[]
  details: Record<string, Obj>
  // How long the answer to a command takes, in milliseconds.
  delay: Record<string, number>
  // What it answers besides (or instead), by command, and what it says it can do besides: a console with every page in it.
  also: Record<string, unknown>
  // What it answers to a command with its payload, before anything else; nothing: as it would.
  answer?: (command: string, payload: Obj) => { data: unknown } | { error: string; code: string } | undefined
  capabilities: string[]
}

export const start = async (page: Page, role: ScriptedRole, over: Partial<State> = {}, path = '/health') => {
  const state: State = { findings: [], silences: [], sessions: 6, layout: {}, down: false, hold: false, trends: true, events: true, drilldown: false, young: false, stalled: 0, changes: [], omitted: [], vaults: [vault(4, 'Photos'), vault(5, 'Family tapes')], details: {}, delay: {}, also: {}, capabilities: [], ...over }
  const sockets: { push: (command: string, data: unknown) => void; close: () => void }[] = []
  const manage = role === 'all' || (Array.isArray(role) && role.includes('admin.stats.manage'))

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
    const said = state.answer?.(frame.command, p)
    if (said) return said
    if (frame.command in state.also) return { data: state.also[frame.command] }
    switch (frame.command) {
      case 'meta.hello':
        return { data: { server: { name: 'vaulthalla', version: '1.45.0' }, protocol: { version: 3, min: 1, max: 3 }, capabilities: ['health.findings', 'health.push', ...(state.events ? ['health.evidence'] : []), ...(state.drilldown ? ['health.drilldown'] : []), ...state.capabilities], commands: [], contract: { contract_version: 3, contract_hash: 'x', ws_hash: 'x', models_hash: 'x' } } }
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
        return { data: { stats: { ...health(), attention: [], sections: [], cards: cards(raised, state.sessions, state.stalled) } } }
      }
      case 'stats.system.trends':
        if (state.hold) return { hold: true }
        return state.trends ? { data: { stats: { window_hours: Number(p.window_hours), checked_at: NOW, series: state.young ? youngSeries() : (state.drilldown ? drilldownSeries : series)(Number(p.window_hours)) } } } : { error: 'No snapshots', code: 'unavailable' }
      case 'health.events.list': {
        if (!state.events) return { error: 'Unknown command', code: 'invalid' }
        const events = [...(state.drilldown ? RUN_EVENTS : EVENTS), ...(state.changes as typeof EVENTS)].sort((a, b) => b.at - a.at).filter(e => e.at >= Number(p.since) && e.at < Number(p.until))
        return { data: { events, since: p.since, until: p.until, limit: p.limit, truncated: false, omitted: state.omitted } }
      }
      case 'storage.vault.list':
        return { data: { vaults: state.vaults } }
      case 'storage.vault.get': {
        const one = state.vaults.find(v => v.id === p.id)
        return one ? { data: { vault: one } } : { error: 'No such vault', code: 'not_found' }
      }
      case 'stats.vault.storage':
        return { data: { stats: { vaults: [{ vault_id: p.vault_id, backend_status: 'healthy', vault_size_bytes: 2.1e11 }] } } }
      case 'trash.server.get':
        return { data: { server: { keep: '24h', keep_seconds: 86_400, max_size: '5%', low_space: '10%', limit_bytes: 2e11, disk: { size_bytes: 1.0e12, used_bytes: 4.92e11, free_bytes: 5.08e11, low: false, low_below_bytes: 1e11, warning: null }, ...TRASH } } }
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
      default: {
        const stats = state.details[frame.command] ?? DETAILS[frame.command]
        if (stats) return state.hold ? { hold: true } : { data: { stats } }
        return undefined
      }
    }
  }
  const OWNED = /^(meta\.hello|health\.|stats\.|storage\.vault\.(list|get)$|trash\.server\.get|dashboard\.preferences\.)/
  const inTime = (frame: Frame) => {
    const said = answer(frame)
    return said && state.delay[frame.command] ? { ...said, after: state.delay[frame.command] } : said
  }
  const sent = await scriptWs(page, c => OWNED.test(c) || c in state.also, inTime, {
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

export const SHOTS = process.env.VAULTHALLA_E2E_SHOTS
// Every picture also proves that nothing makes the page wider than the window.
export const shoot = async (page: Page, name: string) => {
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
