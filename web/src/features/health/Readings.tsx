import React from 'react'
import { cn } from '@/util/cn'

export interface Reading {
  label: string
  value: React.ReactNode
  // The time or the circumstances it stands for: "since the server started".
  note?: string | null
}

// Plain readings, a line each, in as many columns as fit. An unknown one says so.
export const Readings = ({ items, className }: { items: Reading[]; className?: string }) => (
  <dl className={cn('grid gap-x-10 sm:grid-cols-2 xl:grid-cols-3', className)}>
    {items.map(item => (
      <div key={item.label} className="flex items-baseline justify-between gap-4 border-b border-line/60 py-2 text-sm">
        <dt className="min-w-0 text-fg-muted">
          {item.label}
          {item.note ? <span className="block text-xs text-fg-subtle">{item.note}</span> : null}
        </dt>
        <dd className="max-w-[65%] shrink-0 text-right font-medium break-words text-fg tabular">{item.value ?? <span className="font-normal text-fg-faint">not measured</span>}</dd>
      </div>
    ))}
  </dl>
)

export const SubHeading = ({ children, className }: { children: React.ReactNode; className?: string }) => (
  <h4 className={cn('mb-1.5 text-sm font-medium text-fg', className)}>{children}</h4>
)
