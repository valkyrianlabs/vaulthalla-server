'use client'

import React from 'react'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { BellIcon, ChevronRightIcon } from '@/components/ui/icons'
import { formatDateTime, formatRelative } from '@/lib/format'
import { severityTone } from '@/lib/tone'
import { FINDINGS_COPY as C } from '@/features/health/findings/copy'
import { stateText, type SilencedRow } from '@/features/health/findings/model'
import type { FindingActions } from '@/features/health/findings/useFindingActions'

// Every silence, folded away (loaded when there is one, at the end of its page): nobody is told about these, and the page only says how many there are.
export default function Silenced({ rows, actions }: { rows: SilencedRow[]; actions: FindingActions }) {
  return (
    <details id="health-silenced" className="group">
      <summary className="flex w-fit cursor-pointer list-none items-center gap-1.5 rounded-control px-2 py-1 text-sm text-fg-muted transition-colors hover:text-fg sm:px-3 [&::-webkit-details-marker]:hidden">
        <ChevronRightIcon aria-hidden className="size-3.5 transition-transform group-open:rotate-90" />
        {rows.length} silenced
      </summary>
      <p className="mt-1 px-2 text-xs text-fg-subtle sm:px-3">{C.silencedDescription}</p>
      <ul className="mt-2 divide-y divide-line border-y border-line">
        {rows.map(row => (
          <li key={row.key} className="flex items-start gap-3 px-2 py-3 sm:px-3" data-testid="health-silence" data-class={row.class}>
            <StatusIcon tone={severityTone(row.severity)} className="mt-0.5 size-4" label={row.severity === 'error' ? 'Critical' : 'Warning'} />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-medium text-fg">{row.title}</span>
                <Badge>{row.activeNow ? C.activeNow : C.notActiveNow}</Badge>
              </div>
              <p className="mt-0.5 text-xs text-fg-subtle">
                {stateText({ state: 'silenced', mark: row.mark })}
                <span title={formatDateTime(row.mark.set_at)}> · {C.silencedAt(formatRelative(row.mark.set_at))}</span>
              </p>
              {row.mark.note ? <p className="mt-1 text-xs break-words whitespace-pre-line text-fg-subtle">{C.note(row.mark.note)}</p> : null}
            </div>
            {actions.canManage ? (
              <Button size="sm" variant="ghost" disabled={actions.busy(row)} onClick={() => actions.turnBackOn(row)}>
                <BellIcon aria-hidden />
                {C.turnBackOn}
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
    </details>
  )
}
