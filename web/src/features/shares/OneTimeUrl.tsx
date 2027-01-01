'use client'

import React from 'react'
import { CopyButton } from '@/components/ui/Copy'
import { LinkIcon } from '@/components/ui/icons'
import { AddressCheck } from '@/features/shares/ShareThrough'
import type { Place } from '@/features/shares/linkAddress'

export interface NewUrl {
  url: string
  sees: string
  place: Place
}

// The link's one address, shown right after create or rotate (the server never returns it again), and what happens when
// somebody opens it.
export const OneTimeUrl = ({ url, sees, place, onDismiss }: NewUrl & { onDismiss?: () => void }) => (
  <div className="rounded-card border border-accent-line bg-accent-soft p-3.5">
    <div className="mb-2 flex items-center gap-2 text-sm font-medium text-fg">
      <LinkIcon className="size-4 text-accent-text" aria-hidden />
      The link is ready. Copy it now
      {onDismiss ? (
        <button type="button" className="ml-auto text-xs text-fg-subtle hover:text-fg" onClick={onDismiss}>
          Dismiss
        </button>
      ) : null}
    </div>
    <div className="flex items-center gap-2">
      <code className="min-w-0 flex-1 truncate rounded-md border border-line bg-black/40 px-2.5 py-2 font-mono text-xs text-fg" title={url}>
        {url}
      </code>
      <CopyButton text={url} variant="primary" />
    </div>
    <AddressCheck place={place} className="mt-2.5" />
    <p className="mt-2 text-[13px] text-fg-muted">{sees}</p>
    <p className="mt-2 text-xs text-fg-subtle">
      <a href={url} target="_blank" rel="noreferrer" className="text-accent-text hover:underline">
        Open it as they do
      </a>
      . It is only shown once; “Replace link” makes a new one later.
    </p>
  </div>
)
