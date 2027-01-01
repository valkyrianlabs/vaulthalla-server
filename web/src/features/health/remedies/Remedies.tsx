'use client'

// In a finding's details: what this server did about it by itself, what it tried, and what a person can have done with one click.

import React from 'react'
import { Button } from '@/components/ui/Button'
import { notify } from '@/components/ui/Toast'
import { CircleCheckIcon } from '@/components/ui/icons'
import { invalidate, useWsMutation } from '@/lib/query'
import { momentText } from '@/features/health/findings/when'
import type { Finding, HealthFindings } from '@/features/health/findings/model'
import { SideHeading } from '@/features/health/overview/SidePanel'
import { fixesOf, fixText, keyOf, placeOf, type Fix } from './model'

const Offer = ({ fix }: { fix: Fix }) => {
  const apply = useWsMutation('diag.fix.apply', {
    invalidates: ['health.findings.list'],
    onSuccess: ({ fix: now }) => {
      if (now.state === 'not_helped') notify.error(fixText(now, momentText))
      else notify.success('Started', 'The next sync shows whether it helped.')
    },
  })
  const press = () =>
    apply.mutate(
      { rule: fix.rule, vault_id: fix.vault_id, ...(fix.remote_id === null ? {} : { remote_id: fix.remote_id }) },
      {
        onError: error => {
          notify.error(error, 'Not done')
          void invalidate('health.findings.list')   // most often it is no longer offered
        },
      },
    )
  if (!fix.can_apply) return <p className="mt-1 text-xs text-fg-subtle">This account can’t do that.</p>
  return (
    <div className="mt-2">
      <Button size="sm" disabled={apply.isPending} onClick={press}>
        {fix.button}
      </Button>
    </div>
  )
}

export default function Remedies({ finding, cls, health }: { finding: Finding | undefined; cls: string; health: HealthFindings }) {
  const fixes = fixesOf(finding, cls, health.fixed_recently)
  if (!fixes.length) return null
  return (
    <section data-testid="finding-fixes">
      <SideHeading>{fixes.some(f => f.state === 'offered') ? 'What this server can do' : 'What this server did'}</SideHeading>
      <ul className="space-y-3 text-sm text-fg-muted">
        {fixes.map(fix => {
          const place = placeOf(fix, fixes)
          return (
            <li key={keyOf(fix)} data-rule={fix.rule} data-state={fix.state} className="break-words">
              {place ? <span className="block font-medium text-fg">{place}</span> : null}
              {fix.state === 'fixed' ? <CircleCheckIcon aria-hidden className="mr-1.5 inline size-4 align-text-bottom text-ok" /> : null}
              {fixText(fix, momentText)}
              {fix.state === 'offered' ? <Offer fix={fix} /> : null}
            </li>
          )
        })}
      </ul>
    </section>
  )
}
