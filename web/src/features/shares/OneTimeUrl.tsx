'use client'

import React, { useState } from 'react'
import { Button } from '@/components/ui/Button'
import { notify } from '@/components/ui/Toast'
import { CheckIcon, CopyIcon, LinkIcon } from '@/components/ui/icons'
import { AddressCheck } from '@/features/shares/ShareThrough'
import type { Place } from '@/features/shares/linkAddress'

export interface NewUrl {
  url: string
  sees: string
  place: Place
}

// The link's one address, shown right after create or rotate (the server never returns it again), and what happens when
// somebody opens it.
export const OneTimeUrl = ({ url, sees, place, onDismiss }: NewUrl & { onDismiss?: () => void }) => {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(url)
      setCopied(true)
      setTimeout(() => setCopied(false), 1600)
    } catch {
      notify.info('Copy the link manually', 'Clipboard access isn’t available here.')
    }
  }
  return (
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
        <Button size="sm" variant="primary" onClick={copy}>
          {copied ? <CheckIcon aria-hidden /> : <CopyIcon aria-hidden />}
          {copied ? 'Copied' : 'Copy'}
        </Button>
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
}
