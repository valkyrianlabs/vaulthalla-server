'use client'

import React, { useState } from 'react'
import dynamic from 'next/dynamic'
import { cn } from '@/util/cn'
import { toneClasses } from '@/lib/tone'
import { formatInt } from '@/lib/format'
import { TriangleExclamationIcon } from '@/components/ui/icons'
import { TRANSFER_STATE, percentOf, progressText, refusedText, whoOf, type Transfers } from '@/features/transfers/model'

const TransfersDialog = dynamic(() => import('@/features/transfers/TransfersDialog').then(m => m.TransfersDialog), { ssr: false })

// The linked server it opens at had no room for the last one (its quota for links).
export const RefusedLine = ({ transfers, server, className }: { transfers?: Transfers; server: string | null | undefined; className?: string }) => {
  if (!transfers?.refused) return null
  const { title, text } = refusedText(transfers.refused, server || 'the server it opens at')
  return (
    <p className={cn('flex items-start gap-1.5 text-xs text-warn', className)} data-testid="refused-line">
      <TriangleExclamationIcon className="mt-0.5 size-3 shrink-0" aria-hidden />
      <span>
        {title}. {text}
      </span>
    </p>
  )
}

// The latest download of a link or a gift in one line; press it for all of them.
export const TransferLine = ({ id, name, transfers, className }: { id: string; name: string; transfers?: Transfers; className?: string }) => {
  const [open, setOpen] = useState(false)
  const latest = transfers?.latest
  if (!latest) return null
  const { label, tone } = TRANSFER_STATE[latest.state]
  const others = transfers.running + transfers.interrupted + transfers.complete - 1
  return (
    <>
      <button
        type="button"
        data-testid="transfer-line"
        onClick={event => {
          event.stopPropagation()
          setOpen(true)
        }}
        className={cn('group block max-w-full text-left text-xs text-fg-subtle', className)}>
        <span className="flex max-w-full items-center gap-1.5">
          <span className={cn('size-1.5 shrink-0 rounded-full', toneClasses[tone].dot, latest.state === 'running' && 'animate-pulse')} aria-hidden />
          <span className="min-w-0 truncate tabular group-hover:text-fg group-hover:underline" title={`${label}: ${whoOf(latest)}`}>
            <span className={toneClasses[tone].text}>{label}</span> {progressText(latest)}
            {others > 0 ? `, and ${formatInt(others)} more` : ''}
          </span>
        </span>
        {latest.state === 'running' ? (
          <span className="mt-1 block h-1 w-48 max-w-full overflow-hidden rounded-full bg-surface-3" aria-hidden>
            <span className="block h-full rounded-full bg-accent transition-[width]" style={{ width: `${percentOf(latest)}%` }} />
          </span>
        ) : null}
      </button>
      {open ? <TransfersDialog id={id} name={name} onClose={() => setOpen(false)} /> : null}
    </>
  )
}
