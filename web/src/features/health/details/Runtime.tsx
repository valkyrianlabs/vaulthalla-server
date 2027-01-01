'use client'

// What the disclosures of the Runtime page hold. One chunk, loaded when the first of them is opened.

import React from 'react'
import { useWs } from '@/lib/query'
import { Badge } from '@/components/ui/Badge'
import { DataTable, type Column } from '@/components/ui/DataTable'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { formatDuration, formatInt } from '@/lib/format'
import { Detail, Fact, Readings, Status, SubHeading, type Reading } from '@/features/health/components'
import { detailPoll } from '@/features/health/hooks'
import { bool, int, list, num, obj, seconds, text, type Raw } from '@/features/health/read'

const useReport = () => useWs('stats.system.health', null, detailPoll)

// "FsChangeNotifier" reads "Fs change notifier"; the class's own name stays in the title for whoever searches the log.
const spoken = (name: string) => {
  const words = name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2').replace(/ Service$/, '').split(' ')
  return words.map((w, i) => (i && !/^[A-Z0-9]+$/.test(w) ? w.toLowerCase() : w)).join(' ')
}

// The ones that don't run come first, with a word; the rest is a plain list.
export const Services = () => (
  <Detail query={useReport()}>
    {stats => {
      const all = list(obj(stats.runtime).services).map(s => ({
        name: text(s.entry_name) ?? text(s.service_name) ?? 'Service',
        running: s.interrupted === true ? false : bool(s.running),
        word: s.interrupted === true ? 'Interrupted' : 'Stopped',
      }))
      const down = all.filter(s => s.running !== true)
      const up = all.filter(s => s.running === true)
      if (!all.length) return <p className="text-sm text-fg-subtle">The server named no services.</p>
      return (
        <>
          {down.length ? (
            <ul className="mb-4 border-y border-line">
              {down.map(s => (
                <li key={s.name} className="flex items-center justify-between gap-3 border-b border-line/60 py-2.5 text-sm last:border-0">
                  <span className="font-medium text-fg">{spoken(s.name)}</span>
                  <Badge tone={s.running === null ? 'unknown' : 'danger'}>{s.running === null ? 'Unknown' : s.word}</Badge>
                </li>
              ))}
            </ul>
          ) : null}
          <ul className="columns-2 gap-x-8 text-sm text-fg-muted lg:columns-3 xl:columns-4">
            {up.map(s => (
              <li key={s.name} title={s.name} className="flex break-inside-avoid items-center gap-2 py-1">
                <StatusIcon tone="ok" label="Running" />
                <span className="min-w-0 truncate">{spoken(s.name)}</span>
              </li>
            ))}
          </ul>
        </>
      )
    }}
  </Detail>
)

// What protects the sealed secrets when it isn't hardware (#326).
const POSTURE_NOTE: Record<string, string> = {
  software: 'software TPM, no hardware binding',
  development: 'development files, no hardware binding',
  unknown: 'protection unknown',
}

const COMPONENTS: Record<string, string> = {
  storage_manager: 'Storage',
  api_key_manager: 'Provider credentials',
  auth_manager: 'Sign-in',
  session_manager: 'Sessions',
  secrets_manager: 'Secrets',
  sync_controller: 'Sync',
  fs_cache: 'Filesystem cache',
  shell_usage_manager: 'Command line',
  http_cache_stats: 'Preview cache',
  fuse_session: 'Filesystem',
}

// Configured mode next to what the mount actually is (the server never reports a configured mount as mounted). A disabled mount
// keeps the server's note when it has one (macOS: Finder access is Vaulthalla Desktop's).
const mountOf = (deps: Raw): string => {
  const mode = String(deps.fuse_mount)
  const state = text(deps.mount_state)
  const detail = text(deps.mount_detail)
  if (mode === 'disabled') return detail ? `Off: ${detail}` : 'Off'
  if (!state) return mode
  if (state === 'mounted') return text(deps.mount_isolation) ? `Mounted (${mode}, isolation ${deps.mount_isolation})` : `Mounted (${mode})`
  const words = state.replace('_', ' ')
  return `${words.charAt(0).toUpperCase()}${words.slice(1)} (${mode})${detail ? `: ${detail}` : ''}`
}

export const Components = () => (
  <Detail query={useReport()}>
    {stats => {
      const deps = obj(stats.deps)
      const protocols = obj(stats.protocols)
      const admin = bool(obj(stats.shell).admin_uid_bound)
      const posture = text(deps.secrets_posture)
      const policy = text(deps.secrets_policy)
      const said = (value: string) => <span className="font-normal">{value}</span>
      const components: Reading[] = Object.keys(COMPONENTS)
        .filter(k => k in deps && !(k === 'fuse_session' && deps.fuse_mount === 'disabled'))
        .map(k => ({ label: COMPONENTS[k], value: <Fact value={bool(deps[k])} /> }))
      return (
        <div className="space-y-6">
          <div>
            <SubHeading>Components</SubHeading>
            <Readings items={components} />
          </div>
          <div>
            <SubHeading>Protocols</SubHeading>
            <Readings
              items={[
                { label: 'Protocol service', value: <Fact value={bool(protocols.running)} yes="Running" no="Stopped" /> },
                { label: 'Network loop', value: <Fact value={bool(protocols.io_context_initialized)} /> },
                { label: 'WebSocket', value: protocols.websocket_configured === false ? said('Off') : <Fact value={bool(protocols.websocket_ready)} /> },
                { label: 'Previews over HTTP', value: protocols.http_preview_configured === false ? said('Off') : <Fact value={bool(protocols.http_preview_ready)} /> },
              ]}
            />
          </div>
          <div>
            <SubHeading>Setup</SubHeading>
            <Readings
              className="xl:grid-cols-2"
              items={[
                ...(typeof deps.fuse_mount === 'string' ? [{ label: 'Filesystem mount', value: said(mountOf(deps)) }] : []),
                ...(text(deps.secrets_backend) ?
                  [{ label: 'Secrets are sealed by', value: said(`${deps.secrets_backend}${posture && posture !== 'hardware' ? ` (${POSTURE_NOTE[posture] ?? posture})` : ''}`) }]
                : []),
                ...(policy && policy !== 'none' ?
                  [{ label: 'Bound to TPM PCR 7', value: said(`${formatInt(num(deps.secrets_pcr_bound) ?? 0)} secrets${text(deps.secrets_warning) ? `. ${deps.secrets_warning}` : ''}`) }]
                : []),
                { label: 'Administrator of the command line', value: admin === null ? null : said(admin ? 'Set' : 'Not set up') },
              ]}
            />
          </div>
        </div>
      )
    }}
  </Detail>
)

export const Gateway = () => (
  <Detail query={useReport()}>
    {stats => {
      const gateway = obj(stats.s3_gateway)
      return (
        <Readings
          items={[
            { label: 'State', value: <Fact value={bool(gateway.running) && bool(gateway.ready)} yes="Running and ready" no={bool(gateway.running) ? 'Running, not ready' : 'Stopped'} /> },
            { label: 'Listens on', value: text(gateway.host) && num(gateway.port) !== null ? <span className="font-mono text-xs">{`${gateway.host}:${gateway.port}`}</span> : null },
            { label: 'Open sessions', value: int(gateway.active_sessions), note: 'now' },
            { label: 'Requests', value: int(gateway.total_requests), note: 'since the server started' },
            { label: 'Failed requests', value: int(gateway.failed_requests), note: 'since the server started' },
          ]}
        />
      )
    }}
  </Detail>
)

const right = { className: 'text-right', headerClassName: 'text-right' }
const number = (v: unknown) => <span className="tabular">{int(v) ?? '—'}</span>
const poolColumns: Column<Raw>[] = [
  {
    key: 'name',
    header: 'Pool',
    cell: p => (
      <>
        <span className="font-medium text-fg">{text(p.name)}</span>
        <span className="block text-xs text-fg-subtle tabular sm:hidden">
          {int(p.busy_worker_count) ?? '—'} of {int(p.worker_count) ?? '—'} busy
        </span>
      </>
    ),
    sortValue: p => text(p.name),
  },
  { key: 'status', header: 'State', cell: p => (p.stopped === true ? <Badge tone="danger">Stopped</Badge> : <Status value={text(p.status)} />) },
  { key: 'workers', header: 'Workers', cell: p => number(p.worker_count), sortValue: p => num(p.worker_count), hideBelow: 'sm', ...right },
  { key: 'busy', header: 'Busy', cell: p => number(p.busy_worker_count), sortValue: p => num(p.busy_worker_count), hideBelow: 'sm', ...right },
  { key: 'queue', header: 'Jobs waiting', cell: p => number(p.queue_depth), sortValue: p => num(p.queue_depth), ...right },
  {
    key: 'pressure',
    header: 'Per worker',
    cell: p => <span className="tabular">{num(p.pressure_ratio)?.toFixed(2) ?? '—'}</span>,
    sortValue: p => num(p.pressure_ratio),
    hideBelow: 'sm',
    ...right,
  },
]

export const Pools = () => (
  <Detail query={useWs('stats.system.threadpools', null, detailPoll)}>
    {stats => (
      <DataTable rows={list(stats.pools)} columns={poolColumns} rowKey={p => String(p.name)} empty="The server named no worker pools." initialSort={{ key: 'pressure', dir: 'desc' }} />
    )}
  </Detail>
)

export const Sessions = () => (
  <Detail query={useWs('stats.system.connections', null, detailPoll)}>
    {stats => (
      <Readings
        items={[
          { label: 'People', value: int(stats.active_human_sessions), note: 'now' },
          { label: 'Share visitors', value: int(stats.active_share_sessions), note: 'now' },
          { label: 'Share visitors signing in', value: int(stats.active_share_pending_sessions), note: 'now' },
          { label: 'Paired devices', value: int(obj(stats.sessions_by_mode).device), note: 'now' },
          { label: 'Not signed in', value: int(stats.active_unauthenticated_sessions), note: 'now' },
          { label: 'Longest open', value: seconds(stats.oldest_session_age_seconds) },
          { label: 'Longest without signing in', value: num(stats.active_unauthenticated_sessions) === 0 ? 'none' : seconds(stats.oldest_unauthenticated_session_age_seconds) },
          { label: 'Closed when idle for', value: num(stats.idle_timeout_minutes) === null ? null : formatDuration(Number(stats.idle_timeout_minutes) * 60) },
          { label: 'Closed without a sign-in after', value: seconds(stats.unauthenticated_timeout_seconds) },
          // Only what this server counts: no line for a counter it doesn't have.
          ...(num(stats.connections_opened_24h) === null ? [] : [{ label: 'Opened', value: int(stats.connections_opened_24h), note: 'in the last 24 hours' }]),
          ...(num(stats.connection_errors_24h) === null ? [] : [{ label: 'Connection errors', value: int(stats.connection_errors_24h), note: 'in the last 24 hours' }]),
        ]}
      />
    )}
  </Detail>
)
