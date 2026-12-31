'use client'

// The one set of health building blocks every health page uses: live status, backend severity badges, issue
// lists, section panels and yes/no facts. States come only from the backend (see model.ts), and each has its icon.

import React from 'react'
import Link from 'next/link'
import type { UseQueryResult } from '@tanstack/react-query'
import { cn } from '@/util/cn'
import { Badge } from '@/components/ui/Badge'
import { Panel } from '@/components/ui/Panel'
import { ErrorState, Skeleton } from '@/components/ui/State'
import { StatusChip } from '@/components/ui/StatusChip'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { ChevronRightIcon } from '@/components/ui/icons'
import { formatTime, titleCase } from '@/lib/format'
import { severityTone } from '@/lib/tone'
import { errorMessage } from '@/lib/ws/errors'
import { cardState, healthHref, sortIssues, statusMark, type Card, type Issue } from '@/features/health/model'

type LiveQuery = Pick<UseQueryResult<unknown>, 'dataUpdatedAt' | 'isFetching' | 'isError' | 'error' | 'data'>

// When this data was last refreshed, and whether the last refresh failed. Says nothing about health.
export const LiveStatus = ({ query, className }: { query: LiveQuery; className?: string }) => {
  const updated = query.dataUpdatedAt ? formatTime(query.dataUpdatedAt) : null
  if (query.isError && query.data !== undefined)
    return (
      <Badge tone="warn" className={className} title={errorMessage(query.error)}>
        Stale · last update {updated}
      </Badge>
    )
  if (!updated) return null
  return (
    <span className={cn('text-xs text-fg-subtle tabular', className)}>Updated {updated}</span>
  )
}

// A raw status word of a detail payload with its mark; `word` where the page knows a better one.
export const Status = ({ value, word }: { value: string | null | undefined; word?: string }) => {
  const mark = statusMark(value)
  if ('state' in mark) return <StatusChip state={mark.state} />
  return <Badge tone={mark.tone}>{word ?? titleCase(mark.word)}</Badge>
}

// Backend warnings/errors, worst first, each linking to where it can be looked at.
export const IssueList = ({ issues, limit, className }: { issues: Issue[]; limit?: number; className?: string }) => {
  const sorted = sortIssues(issues)
  const shown = limit ? sorted.slice(0, limit) : sorted
  return (
    <ul className={cn('divide-y divide-line', className)}>
      {shown.map((issue, index) => (
        <li key={`${issue.code}-${issue.cardId ?? ''}-${index}`}>
          <Link
            href={healthHref(issue.href)}
            className="group flex items-start gap-3 px-1 py-2.5 transition-colors hover:bg-surface-1 focus-visible:bg-surface-1">
            <StatusIcon tone={severityTone(issue.severity)} className="mt-0.5 size-4" />
            <span className="min-w-0 flex-1">
              {issue.title ? <span className="mr-2 text-sm font-medium text-fg">{issue.title}</span> : null}
              <span className="text-sm text-fg-muted">{issue.message}</span>
            </span>
            <ChevronRightIcon aria-hidden className="mt-1 size-3 shrink-0 text-fg-faint group-hover:text-fg-subtle" />
          </Link>
        </li>
      ))}
      {limit && sorted.length > limit ? (
        <li className="px-1 py-2 text-xs text-fg-subtle">and {sorted.length - limit} more</li>
      ) : null}
    </ul>
  )
}

// A yes/no fact the backend reported (a service running, a dependency ready). null is "not available". `neutral`: a choice
// somebody made (a feature switched off), so "no" is nothing bad.
export const Fact = ({
  value,
  yes = 'Ready',
  no = 'Not ready',
  neutral = false,
}: {
  value: boolean | null | undefined
  yes?: string
  no?: string
  neutral?: boolean
}) => {
  if (value === null || value === undefined) return <span className="text-fg-faint">not available</span>
  return (
    <span className="inline-flex items-center gap-1.5 text-fg">
      {neutral ? null : <StatusIcon tone={value ? 'ok' : 'danger'} />}
      {value ? yes : no}
    </span>
  )
}

// A detail-page section: anchor id, the backend card's severity and issues in the header, live status, and the
// raw detail payload rendered through `children`.
export function HealthSection<T>({
  id,
  title,
  description,
  card,
  cardPending,
  query,
  actions,
  children,
  pending,
}: {
  id: string
  title: string
  description?: string
  card: Card | undefined
  cardPending?: boolean
  query: UseQueryResult<T>
  actions?: React.ReactNode
  children: (data: T) => React.ReactNode
  pending?: React.ReactNode
}) {
  const issues = card ? [...card.errors, ...card.warnings] : []
  return (
    <Panel
      id={id}
      className="scroll-mt-24"
      title={
        <span className="inline-flex flex-wrap items-center gap-2">
          {title}
          {!card && cardPending ? <Skeleton className="h-6 w-20 rounded-full" /> : <StatusChip state={cardState(card)} />}
        </span>
      }
      description={card && !card.available ? (card.unavailableReason ?? description) : (card?.summary || description)}
      actions={
        <>
          {actions}
          <LiveStatus query={query} />
        </>
      }>
      {issues.length ? <IssueList issues={issues} className="mb-4 rounded-control border border-line px-2" /> : null}
      {query.isPending ? (
        (pending ?? <SectionSkeleton />)
      ) : query.data === undefined ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} className="py-8" />
      ) : (
        children(query.data)
      )}
    </Panel>
  )
}

export const SectionSkeleton = () => (
  <div className="space-y-3" aria-hidden>
    <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
      {Array.from({ length: 4 }, (_, i) => (
        <Skeleton key={i} className="h-16 rounded-card" />
      ))}
    </div>
    <Skeleton className="h-24 rounded-card" />
  </div>
)

export const SubHeading = ({ children, className }: { children: React.ReactNode; className?: string }) => (
  <h3 className={cn('mb-2 text-xs font-medium tracking-wide text-fg-subtle uppercase', className)}>{children}</h3>
)
