'use client'

import React from 'react'
import { cn } from '@/util/cn'
import { Button } from '@/components/ui/Button'
import { CircleXmarkIcon, LockIcon, MagnifyingGlassIcon, TriangleExclamationIcon } from '@/components/ui/icons'
import { errorMessage, isWsError } from '@/lib/ws/errors'

export const EmptyState = ({
  icon: Icon,
  title,
  description,
  action,
  className,
}: {
  icon?: React.ComponentType<React.SVGProps<SVGSVGElement>>
  title: React.ReactNode
  description?: React.ReactNode
  action?: React.ReactNode
  className?: string
}) => (
  <div className={cn('flex flex-col items-center justify-center px-6 py-14 text-center', className)}>
    {Icon ? (
      <div className="mb-4 grid size-12 place-items-center rounded-2xl border border-line bg-surface-2 text-accent-text">
        <Icon className="size-5" aria-hidden />
      </div>
    ) : null}
    <p className="text-[15px] font-medium text-fg">{title}</p>
    {description ? <p className="mt-1 max-w-md text-sm text-fg-subtle">{description}</p> : null}
    {action ? <div className="mt-5">{action}</div> : null}
  </div>
)

// Renders a failed load. Refusals get a "no access" state instead of an error, and never a spinner.
export const ErrorState = ({ error, onRetry, className }: { error: unknown; onRetry?: () => void; className?: string }) => {
  if (isWsError(error, 'denied'))
    return (
      <EmptyState
        icon={LockIcon}
        className={className}
        title="You don't have access to this"
        description="Your role doesn't include the permission this page needs. Ask an administrator if you think it should."
      />
    )
  if (isWsError(error, 'not_found'))
    return <EmptyState icon={MagnifyingGlassIcon} className={className} title="Not found" description={errorMessage(error)} />
  return (
    <EmptyState
      icon={TriangleExclamationIcon}
      className={className}
      title={isWsError(error, 'disconnected', 'timeout') ? 'Cannot reach the server' : 'This failed to load'}
      description={errorMessage(error)}
      action={onRetry ? <Button onClick={onRetry}>Try again</Button> : undefined}
    />
  )
}

interface QueryLike<T> {
  data: T | undefined
  error: unknown
  isPending: boolean
  refetch: () => unknown
}

// The one way a page renders async data: pending → skeleton/spinner, error → typed error state, data → children.
export function QueryState<T>({
  query,
  children,
  pending,
  className,
}: {
  query: QueryLike<T>
  children: (data: T) => React.ReactNode
  pending?: React.ReactNode
  className?: string
}) {
  if (query.isPending)
    return (
      <>
        {pending ?? (
          <Loading className={className} />
        )}
      </>
    )
  if (query.error || query.data === undefined)
    return <ErrorState className={className} error={query.error} onRetry={() => void query.refetch()} />
  return <>{children(query.data)}</>
}

// Holds the place of rows that are on their way: in a list's own frame on a bare page, plain inside a panel or a dialog.
export const Loading = ({ rows = 5, className }: { rows?: number; className?: string }) => (
  <div
    role="status"
    aria-label="Loading"
    className={cn('not-in-[.panel,[role=dialog]]:panel animate-fade-in space-y-3 not-in-[.panel,[role=dialog]]:p-4', className)}>
    {Array.from({ length: rows }, (_, i) => (
      <div key={i} className="skeleton h-9" style={{ opacity: 1 - (i * 0.8) / rows }} />
    ))}
  </div>
)

export const Skeleton = ({ className }: { className?: string }) => <div className={cn('skeleton h-4', className)} aria-hidden />

export const InlineError = ({ error, className }: { error: unknown; className?: string }) =>
  error ? (
    <p role="alert" className={cn('flex items-start gap-2 rounded-control border border-danger-line bg-danger-soft px-3 py-2 text-sm text-danger', className)}>
      <CircleXmarkIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
      <span className="min-w-0 break-words">{errorMessage(error)}</span>
    </p>
  ) : null
