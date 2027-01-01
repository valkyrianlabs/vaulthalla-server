'use client'

// "Most likely": what the server guesses is behind a finding, what speaks for it, and where to look first. Loaded when somebody opens a
// finding whose server sends it (Inspector).

import React from 'react'
import Link from 'next/link'
import { ChevronRightIcon } from '@/components/ui/icons'
import { momentText } from '@/features/health/findings/when'
import { SideHeading } from '@/features/health/overview/SidePanel'
import { CommandCopy } from '@/features/vaults/CommandCopy'
import { LIKELY_COPY as C, likelyOf } from './model'

export default function Likely({ finding }: { finding: object }) {
  const told = likelyOf(finding)
  if (!told) return null
  return (
    <section data-testid="inspector-likely">
      <SideHeading>{C.title}</SideHeading>
      {told.note ? <p className="text-sm text-fg-muted">{told.note}</p> : null}
      <ul className="space-y-2.5">
        {told.causes.map(cause => (
          <li key={cause.id} className="rounded-control border border-line px-3.5 py-3" data-cause={cause.id}>
            {cause.likely ? null : <p className="text-xs text-fg-subtle">{C.possible}</p>}
            <p className="text-sm font-medium text-fg">{cause.words}</p>
            <dl className="mt-2 space-y-1 text-xs">
              {cause.facts.map((fact, i) => (
                <div key={i} className="flex flex-wrap gap-x-2">
                  <dt className="text-fg-subtle">{fact.label}</dt>
                  <dd className="min-w-0 break-words text-fg-muted">{[fact.value, fact.at === null ? null : momentText(fact.at)].filter(Boolean).join(', ')}</dd>
                </div>
              ))}
            </dl>
            {cause.look?.href ? (
              <Link href={cause.look.href} aria-label={`${C.lookFirst}: ${cause.look.label}`} className="mt-2.5 inline-flex items-center gap-1.5 text-sm font-medium text-accent-text hover:underline">
                {cause.look.label}
                <ChevronRightIcon aria-hidden className="size-3" />
              </Link>
            ) : cause.look?.line ? (
              <div className="mt-2.5">
                <p className="text-xs text-fg-subtle">{cause.look.label}</p>
                <CommandCopy label={`Copy: ${cause.look.label || cause.look.line}`} command={cause.look.line} />
              </div>
            ) : null}
          </li>
        ))}
      </ul>
      {told.missing.map(line => (
        <p key={line} className="mt-2 text-xs text-fg-subtle">{line}</p>
      ))}
    </section>
  )
}
