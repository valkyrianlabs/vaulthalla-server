'use client'

// What the disclosures of the Activity page hold. One chunk, loaded when the first of them is opened.

import React from 'react'
import { useWs } from '@/lib/query'
import { Meter } from '@/components/ui/Stat'
import { ChevronRightIcon } from '@/components/ui/icons'
import { formatBytes, formatDateTime, formatInt, formatRelative, titleCase } from '@/lib/format'
import { BarList } from '@/features/health/charts'
import { formatUnit } from '@/features/health/units'
import { Detail, DetailSkeleton, Readings, Status, SubHeading } from '@/features/health/components'
import { detailPoll } from '@/features/health/hooks'
import { int, list, num, obj, seconds, text } from '@/features/health/read'
import { DaySparkline } from '@/features/health/overview/CheckRows'
import { useHealth } from '@/features/health/state'
import { groupTrends } from '@/features/health/trends/series'

const useOperations = () => useWs('stats.system.operations', null, detailPoll)
const sentence = (word: string) => titleCase(word).replace(/ (\w)/g, (_, c: string) => ` ${c.toLowerCase()}`)

// A list, not a table: a path and an error are as long as they are.
export const Failures = () => (
  <Detail query={useOperations()}>
    {stats => {
      const errors = list(stats.recent_operation_errors)
      if (!errors.length) return <p className="text-sm text-fg-subtle">No operation failed or was cancelled lately.</p>
      return (
        <ul className="border-y border-line" data-testid="health-failures">
          {errors.map((e, i) => (
            <li key={`${e.occurred_at}-${i}`} className="border-b border-line/60 py-3 text-sm last:border-0">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="font-medium text-fg">{sentence(text(e.operation) ?? 'Operation')}</span>
                <Status value={text(e.status)} word={text(e.status) === 'error' ? 'Failed' : undefined} />
                <span className="ml-auto text-xs text-fg-subtle" title={formatDateTime(e.occurred_at)}>
                  {formatRelative(e.occurred_at)}
                </span>
              </div>
              {(text(e.path) ?? text(e.target)) ? <p className="mt-1 font-mono text-xs break-all text-fg-muted">{text(e.path) ?? text(e.target)}</p> : null}
              {text(e.error) ? <p className="mt-1 break-words text-fg-muted">{text(e.error)}</p> : null}
            </li>
          ))}
        </ul>
      )
    }}
  </Detail>
)

export const Kinds = () => (
  <Detail query={useOperations()}>
    {stats => (
      <div className="grid gap-x-12 gap-y-6 sm:grid-cols-2">
        {(
          [
            ['By kind', obj(stats.operations_by_type)],
            ['By result', obj(stats.operations_by_status)],
          ] as const
        ).map(([title, counts]) => (
          <div key={title}>
            <SubHeading>{title}</SubHeading>
            <BarList
              emptyLabel="No operation on record."
              items={Object.keys(counts)
                .map(key => ({ key, label: sentence(key), value: num(counts[key]), display: formatInt(counts[key]) }))
                .sort((a, b) => (b.value ?? 0) - (a.value ?? 0))}
            />
          </div>
        ))}
        <p className="text-xs text-fg-subtle sm:col-span-2">Every operation on record.</p>
      </div>
    )}
  </Detail>
)

export const Uploads = () => (
  <Detail query={useOperations()}>
    {stats => {
      const [received, expected] = [num(stats.upload_bytes_received_active), num(stats.upload_bytes_expected_active)]
      return (
        <div className="space-y-4">
          {received !== null && expected ? (
            <div className="max-w-xl">
              <Meter ratio={received / expected} label="Received of the running uploads" />
              <p className="mt-2 text-sm text-fg-muted tabular">
                {formatBytes(received)} of {formatBytes(expected)} received
              </p>
            </div>
          ) : null}
          <Readings
            items={[
              { label: 'Running', value: int(stats.active_share_uploads), note: 'now' },
              { label: 'Not moving', value: int(stats.stalled_share_uploads), note: seconds(stats.stale_threshold_seconds) ? `for ${seconds(stats.stale_threshold_seconds)} or longer` : 'now' },
              { label: 'Failed', value: int(stats.failed_share_uploads_24h), note: 'in the last 24 hours' },
              { label: 'Oldest running', value: num(stats.active_share_uploads) === 0 ? 'none' : seconds(stats.oldest_active_upload_age_seconds) },
            ]}
          />
        </div>
      )
    }}
  </Detail>
)

// Every recorded series, by what it is about. Each opens large.
export const TrendList = () => {
  const { trends, trendsPending, explore } = useHealth()
  if (trendsPending) return <DetailSkeleton />
  if (!trends?.series.size) return <p className="text-sm text-fg-subtle">Nothing was recorded in the last 24 hours. The server records a reading every few minutes while statistics are on.</p>
  return (
    <div className="gap-x-12 lg:columns-2" data-testid="health-trends">
      {groupTrends(trends.series.values()).map(group => (
        <div key={group.title} className="mb-6 break-inside-avoid">
          <SubHeading>{group.title}</SubHeading>
          <ul className="border-t border-line/60">
            {group.trends.map(trend => {
              const last = trend.points[trend.points.length - 1]
              return (
                <li key={trend.key} className="border-b border-line/60">
                  <button
                    type="button"
                    aria-haspopup="dialog"
                    onClick={() => explore(trend.key)}
                    className="group flex min-h-11 w-full cursor-zoom-in items-center gap-3 py-1 text-left text-sm transition-colors hover:bg-surface-1">
                    <span className="min-w-0 flex-1 text-fg-muted group-hover:text-fg">{trend.label}</span>
                    <span className="font-medium text-fg tabular">{last ? formatUnit(last.v, trend.unit) : null}</span>
                    {trend.points.length > 1 ? <DaySparkline trend={trend} until={trends.until} width={72} height={20} /> : <span className="w-[72px]" />}
                    <ChevronRightIcon aria-hidden className="size-3 shrink-0 text-fg-subtle" />
                  </button>
                </li>
              )
            })}
          </ul>
        </div>
      ))}
    </div>
  )
}
