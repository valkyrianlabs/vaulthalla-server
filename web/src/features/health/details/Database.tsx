'use client'

// What the disclosures of the Database page hold. One chunk, loaded when the first of them is opened.

import React from 'react'
import { useWs } from '@/lib/query'
import { formatBytes, formatInt } from '@/lib/format'
import { BarList } from '@/features/health/charts'
import { Detail, Fact, Readings } from '@/features/health/components'
import { detailPoll } from '@/features/health/hooks'
import { bool, bytes, int, list, num, obj, percent, seconds, text } from '@/features/health/read'

const useDb = () => useWs('stats.system.db', null, detailPoll)
const said = (message: string | null) => (message ? <p className="mb-3 rounded-control border border-danger-line bg-danger-soft px-3 py-2 font-mono text-xs break-words text-danger">{message}</p> : null)

export const Everything = () => (
  <Detail query={useDb()}>
    {stats => (
      <>
        {said(text(stats.error))}
        <Readings
          items={[
            { label: 'Connected', value: <Fact value={bool(stats.connected)} yes="Yes" no="No" />, note: text(stats.database_name) },
            { label: 'Busy connections', value: int(stats.connections_active), note: 'now' },
            { label: 'Idle connections', value: int(stats.connections_idle), note: 'now' },
            { label: 'Idle inside a transaction', value: int(stats.connections_idle_in_transaction), note: 'now' },
            { label: 'Connections allowed', value: int(stats.connections_max) },
            { label: 'Oldest open transaction', value: num(stats.oldest_transaction_age_seconds) === null ? 'none' : seconds(stats.oldest_transaction_age_seconds), note: 'now' },
            { label: 'Deadlocks', value: int(stats.deadlocks_24h), note: 'in the last 24 hours' },
            { label: 'Temporary files written', value: bytes(stats.temp_bytes_24h), note: 'in the last 24 hours' },
            { label: 'Reads answered from cache', value: percent(stats.cache_hit_ratio), note: 'in the last hour. Depends on what is read; never a warning' },
            { label: 'Size', value: bytes(stats.db_size_bytes), note: 'now' },
            { label: 'Slow queries', value: int(stats.slow_query_count), note: bool(stats.pg_stat_statements_enabled) === false ? 'needs the extension pg_stat_statements' : 'on record' },
          ]}
        />
      </>
    )}
  </Detail>
)

export const Tables = () => (
  <Detail query={useDb()}>
    {stats => (
      <BarList
        className="max-w-2xl"
        emptyLabel="The server named no tables."
        items={list(stats.largest_tables).map(t => ({
          key: text(t.table_name) ?? '',
          label: <span className="font-mono text-xs">{(text(t.table_name) ?? 'unknown').replace(/^public\./, '')}</span>,
          value: num(t.total_bytes),
          display: (
            <span>
              {formatBytes(t.total_bytes)}
              <span className="ml-2 text-xs font-normal text-fg-subtle">about {formatInt(t.row_estimate)} rows</span>
            </span>
          ),
        }))}
      />
    )}
  </Detail>
)

export const Pool = () => (
  <Detail query={useWs('stats.system.health', null, detailPoll)}>
    {stats => {
      const pool = obj(stats.database)
      const failing = num(pool.consecutive_reconnect_failures)
      return (
        <>
          <p className="mb-2 text-sm text-fg-subtle">The connections Vaulthalla keeps open for itself.</p>
          {said(text(pool.probe_error))}
          <Readings
            items={[
              { label: 'Database answers', value: <Fact value={bool(pool.reachable)} yes="Yes" no="No" />, note: num(pool.probe_latency_ms) === null ? null : `in ${pool.probe_latency_ms} ms` },
              { label: 'In use', value: int(pool.in_use), note: 'now' },
              { label: 'Idle', value: int(pool.idle), note: 'now' },
              { label: 'Broken', value: int(pool.broken_idle), note: 'now' },
              { label: 'Waited in vain for one', value: int(pool.acquire_timeouts), note: 'since the server started' },
              { label: 'Reconnected', value: int(pool.reconnects), note: 'since the server started' },
              { label: 'Failed to reconnect', value: int(pool.reconnect_failures), note: `since the server started${failing ? `, ${failing} in a row now` : ''}` },
            ]}
          />
        </>
      )
    }}
  </Detail>
)
