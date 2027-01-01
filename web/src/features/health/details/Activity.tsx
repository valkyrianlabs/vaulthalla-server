'use client'

// What the disclosures of the Activity page hold. One chunk, loaded when the first of them is opened.

import React from 'react'
import { cn } from '@/util/cn'
import { useWs } from '@/lib/query'
import { Meter } from '@/components/ui/Stat'
import { ChevronRightIcon } from '@/components/ui/icons'
import { formatBytes, formatDateTime, formatInt, formatRelative, titleCase } from '@/lib/format'
import { plainError } from '@/lib/plainError'
import { BarList } from '@/features/health/charts'
import { formatUnit } from '@/features/health/units'
import { Detail, DetailSkeleton, Readings, Status, SubHeading } from '@/features/health/components'
import { failureOf } from '@/features/health/failure'
import { FailureSaid } from '@/features/health/FailureSaid'
import { failureId, whyOf, type Subject } from '@/features/health/findings/evidence'
import { detailPoll } from '@/features/health/hooks'
import { useHash } from '@/features/health/pageHooks'
import { int, list, num, obj, seconds, text } from '@/features/health/read'
import { DaySparkline } from '@/features/health/overview/CheckLine'
import { useHealth } from '@/features/health/state'
import { groupTrends } from '@/features/health/trends/find'
import { DAY_SECONDS, readingOf, type Trend } from '@/features/health/trends/series'

const useOperations = () => useWs('stats.system.operations', null, detailPoll)
const sentence = (word: string) => titleCase(word).replace(/ (\w)/g, (_, c: string) => ` ${c.toLowerCase()}`)

const Failure = ({ id, here, operation, status, at, path, error, failure }: { id?: string; here: boolean; operation: string | null; status: string | null; at: unknown; path: string | null; error: string | null; failure?: unknown }) => {
  const typed = failureOf(failure)
  return (
  <li
    id={id}
    aria-current={here || undefined}
    className={cn('scroll-mt-32 border-b border-line/60 py-3 text-sm last:border-b-0', here && '-mx-3 border-l-2 border-l-accent bg-selection pr-3 pl-2.5')}>
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      <span className="font-medium text-fg">{sentence(operation ?? 'Operation')}</span>
      <Status value={status} word={status === 'error' ? 'Failed' : undefined} />
      <span className="ml-auto text-xs text-fg-subtle" title={formatDateTime(at)}>
        {formatRelative(at)}
      </span>
    </div>
    {path ? <p className="mt-1 font-mono text-xs break-all text-fg-muted">{path}</p> : null}
    {typed ? (
      <div className="mt-1">
        <FailureSaid failure={typed} line={error && plainError(error)} />
      </div>
    ) : error ? (
      <p className="mt-1 break-words text-fg-muted">{plainError(error)}</p>
    ) : null}
  </li>
  )
}

// The failure a link names that the list doesn't have: the finding counts a whole day, the list only holds the latest. What the
// finding itself knows of it is shown, which is everything but the path.
const Elsewhere = ({ id, subject }: { id: string; subject: Subject | undefined }) => (
  <div className="mb-4" data-testid="health-failure-elsewhere">
    <p className="mb-2 text-sm text-fg-muted">
      {subject ? 'The failure you opened is older than the list below, so its path isn’t shown.' : 'The failure you opened is no longer among the latest ones.'}
    </p>
    {subject ? (
      <ul className="border-y border-line">
        <Failure id={id} here operation={subject.name} status="error" at={subject.at} path={null} error={subject.detail} failure={subject.failure} />
      </ul>
    ) : null}
  </div>
)

// A list, not a table: a path and an error are as long as they are. A link can name one of them (health.drilldown).
export const Failures = () => {
  const { health } = useHealth()
  const hash = useHash()
  const wanted = hash.startsWith('failure-') ? hash : null
  return (
    <Detail query={useOperations()}>
      {stats => {
        const errors = list(stats.recent_operation_errors).map(e => ({ ...e, anchor: text(e.id) && text(e.source) ? failureId(text(e.source)!, text(e.id)!) : undefined }) as typeof e & { anchor?: string })
        const failed = (num(stats.failed_operations_24h) ?? 0) + (num(stats.failed_share_uploads_24h) ?? 0)
        const missing = wanted !== null && !errors.some(e => e.anchor === wanted)
        const subject = missing ? (health?.findings ?? []).flatMap(f => whyOf(f).subjects).find(s => s.kind === 'operation' && s.recordId && failureId(s.id, s.recordId) === wanted) : undefined
        return (
          <>
            {missing ? <Elsewhere id={wanted} subject={subject} /> : null}
            {errors.length && failed > errors.length ? <p className="mb-2 text-sm text-fg-subtle">The newest {formatInt(errors.length)} are listed.</p> : null}
            {errors.length ? (
              <ul className="border-y border-line" data-testid="health-failures">
                {errors.map((e, i) => (
                  <Failure
                    key={e.anchor ?? `${e.occurred_at}-${i}`}
                    id={e.anchor}
                    here={e.anchor !== undefined && e.anchor === wanted}
                    operation={text(e.operation)}
                    status={text(e.status)}
                    at={e.occurred_at}
                    path={text(e.path) ?? text(e.target)}
                    error={text(e.error)}
                    failure={e.failure}
                  />
                ))}
              </ul>
            ) : (
              <p className="text-sm text-fg-subtle">No operation failed or was cancelled lately.</p>
            )}
          </>
        )
      }}
    </Detail>
  )
}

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

// A count has bars here, too: a line would read as a level.
const DayBars = ({ trend, until }: { trend: Trend; until: number }) => {
  const most = Math.max(1, ...trend.points.map(p => p.v))
  const x = (t: number) => 72 + ((t - until) / DAY_SECONDS) * 72
  return (
    <svg role="img" aria-label={`${trend.label}, last 24 hours: ${formatUnit(readingOf(trend), trend.unit)}`} width={72} height={20} className="shrink-0 text-series-1">
      {trend.points.map(p => (p.v > 0 ? <rect key={p.t} x={x(p.from ?? p.t)} width={2} y={19 - (p.v / most) * 17} height={(p.v / most) * 17} fill="currentColor" /> : null))}
      <path d="M0,19.5H72" stroke="currentColor" strokeOpacity={0.4} />
    </svg>
  )
}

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
              return (
                <li key={trend.key} className="border-b border-line/60">
                  <button
                    type="button"
                    aria-haspopup="dialog"
                    onClick={() => explore(trend.key)}
                    className="group flex min-h-11 w-full cursor-zoom-in items-center gap-3 py-1 text-left text-sm transition-colors hover:bg-surface-1">
                    <span className="min-w-0 flex-1 text-fg-muted group-hover:text-fg">{trend.label}</span>
                    <span className="font-medium text-fg tabular">{trend.points.length ? formatUnit(readingOf(trend), trend.unit) : null}</span>
                    {trend.counts ? <DayBars trend={trend} until={trends.until} /> : trend.points.length > 1 ? <DaySparkline trend={trend} until={trends.until} width={72} height={20} /> : <span className="w-[72px]" />}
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
