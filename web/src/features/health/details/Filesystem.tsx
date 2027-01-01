'use client'

// What the disclosures of the Filesystem page hold. One chunk, loaded when the first of them is opened.

import React, { useState } from 'react'
import { useWs } from '@/lib/query'
import { Button } from '@/components/ui/Button'
import { DataTable, type Column } from '@/components/ui/DataTable'
import { formatBytes, formatInt, formatPercent } from '@/lib/format'
import { BarList } from '@/features/health/charts'
import { Detail, Readings, type Answer } from '@/features/health/components'
import { detailPoll } from '@/features/health/hooks'
import { bytes, int, list, ms, num, obj, text, type Raw } from '@/features/health/read'

const useFuse = () => useWs('stats.system.fuse', null, detailPoll)
const right = { className: 'text-right whitespace-nowrap', headerClassName: 'text-right' }
const moved = (o: Raw) => [num(o.bytes_read) ? `${formatBytes(o.bytes_read)} read` : null, num(o.bytes_written) ? `${formatBytes(o.bytes_written)} written` : null].filter(Boolean).join(', ')

const columns: Column<Raw>[] = [
  {
    key: 'op',
    header: 'Operation',
    cell: o => (
      <>
        <span className="font-mono text-xs text-fg">{text(o.op)}</span>
        <span className="block text-xs text-fg-subtle tabular sm:hidden">{ms(o.avg_ms)} on average</span>
      </>
    ),
    sortValue: o => text(o.op),
  },
  { key: 'count', header: 'Calls', cell: o => <span className="tabular">{formatInt(o.count)}</span>, sortValue: o => num(o.count), ...right },
  // The ones a program would notice: a lookup of a name that isn't there is an answer.
  { key: 'failed', header: 'Failed', cell: o => <span className="tabular">{formatInt(o.alertable_errors)}</span>, sortValue: o => num(o.alertable_errors), ...right },
  { key: 'expected', header: 'Expected errors', cell: o => <span className="tabular">{formatInt(o.expected_errors)}</span>, sortValue: o => num(o.expected_errors), hideBelow: 'md', ...right },
  { key: 'avg', header: 'Average', cell: o => <span className="tabular">{ms(o.avg_ms) ?? '—'}</span>, sortValue: o => num(o.avg_ms), hideBelow: 'sm', ...right },
  { key: 'max', header: 'Slowest', cell: o => <span className="tabular">{ms(o.max_ms) ?? '—'}</span>, sortValue: o => num(o.max_ms), hideBelow: 'sm', ...right },
  { key: 'io', header: 'Data', cell: o => <span className="tabular">{moved(o) || '—'}</span>, hideBelow: 'lg', ...right },
]

export const Operations = () => {
  const [idle, setIdle] = useState(false)
  return (
    <Detail query={useFuse()}>
      {stats => {
        const all = list(stats.ops)
        const unused = all.filter(o => !num(o.count)).length
        return (
          <div className="space-y-5">
            <Readings
              items={[
                { label: 'Read', value: bytes(stats.read_bytes), note: 'since the server started' },
                { label: 'Written', value: bytes(stats.write_bytes), note: 'since the server started' },
                { label: 'Open files', value: int(stats.open_handles_current), note: num(stats.open_handles_peak) === null ? 'now' : `now, ${int(stats.open_handles_peak)} at most` },
              ]}
            />
            <div>
              <p className="mb-2 text-sm text-fg-subtle">Counted since the server started.</p>
              <DataTable rows={idle ? all : all.filter(o => num(o.count))} columns={columns} rowKey={o => String(o.op)} initialSort={{ key: 'count', dir: 'desc' }} empty="No operation yet." />
              {unused ? (
                <Button variant="link" size="sm" className="mt-2" onClick={() => setIdle(v => !v)}>
                  {idle ? 'Hide the ones nobody called' : `Show ${unused} more that nobody called`}
                </Button>
              ) : null}
            </div>
          </div>
        )
      }}
    </Detail>
  )
}

// The errors people meet; any other keeps its own name only.
const MEANING: Record<string, string> = {
  ENOENT: 'the name doesn’t exist',
  EACCES: 'no permission',
  EPERM: 'not allowed',
  EIO: 'reading or writing failed',
  ENOSPC: 'the disk is full',
  EDQUOT: 'over the quota',
  EEXIST: 'the name exists already',
  ENOTEMPTY: 'the folder isn’t empty',
  ENODATA: 'the attribute doesn’t exist',
  ENOTSUP: 'not supported',
  ETIMEDOUT: 'no answer in time',
}

export const Errors = () => (
  <Detail query={useFuse()}>
    {stats => (
      <div className="max-w-2xl">
        <p className="mb-3 text-sm text-fg-subtle">Counted since the server started. An expected error, such as looking for a name that isn’t there, is an ordinary answer and never raises a finding.</p>
        <BarList
          emptyLabel="No error since the server started."
          items={list(stats.top_errors).map(e => {
            const name = text(e.name) ?? 'unknown'
            const failed = num(e.alertable_count)
            return {
              key: `${e.errno_value}`,
              label: (
                <>
                  <span className="font-mono text-xs text-fg">{name}</span>
                  {MEANING[name] ? <span className="ml-2">{MEANING[name]}</span> : null}
                </>
              ),
              value: num(e.count),
              display: `${formatInt(e.count)}${failed === 0 ? ', expected' : ''}`,
            }
          })}
        />
      </div>
    )}
  </Detail>
)

const Cache = ({ query }: { query: Answer }) => (
  <Detail query={query}>
    {stats => {
      const [hits, misses] = [num(stats.hits), num(stats.misses)]
      const asked = hits !== null && misses !== null ? hits + misses : null
      const op = obj(stats.op)
      return (
        <>
          <p className="mb-2 text-sm text-fg-subtle">Counted since the server started.</p>
          <Readings
            items={[
              { label: 'Answered from cache', value: asked ? formatPercent((hits ?? 0) / asked) : asked === 0 ? 'no requests' : null, note: asked ? `${formatInt(hits)} of ${formatInt(asked)}` : null },
              // No capacity is a cache without a size limit, not a full or an empty one.
              { label: 'Size', value: bytes(stats.used_bytes), note: num(stats.capacity_bytes) ? `now, of ${formatBytes(stats.capacity_bytes)}` : 'now, no size limit' },
              { label: 'Added', value: int(stats.inserts) },
              { label: 'Dropped for room', value: int(stats.evictions) },
              { label: 'Dropped as out of date', value: int(stats.invalidations) },
              { label: 'Read from it', value: bytes(stats.bytes_read) },
              { label: 'Written to it', value: bytes(stats.bytes_written) },
              { label: 'Time to fill', value: num(op.count) ? ms(op.avg_ms) : null, note: num(op.count) ? `on average, ${ms(op.max_ms)} at most` : null },
            ]}
          />
        </>
      )
    }}
  </Detail>
)
export const FsCache = () => <Cache query={useWs('stats.fs.cache', null, detailPoll)} />
export const PreviewCache = () => <Cache query={useWs('stats.http.cache', null, detailPoll)} />
