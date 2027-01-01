'use client'

// Acknowledge, Silence and Turn back on (design/health/findings.md §11), for wherever a finding is shown. `dialog` is the
// silence dialog, to be rendered once.

import React, { useState } from 'react'
import dynamic from 'next/dynamic'
import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { Button } from '@/components/ui/Button'
import { notify } from '@/components/ui/Toast'
import { ArrowRightIcon, BellIcon, BellOffIcon, CheckIcon } from '@/components/ui/icons'
import { FINDINGS_COPY as C } from '@/features/health/findings/copy'
import { controlsFor, type Finding } from '@/features/health/findings/model'
import { useAcknowledge, useTurnBackOn } from '@/features/health/findings/queries'
import { leadsHere } from '@/features/health/pages'
import type { SilenceTarget } from '@/features/health/findings/SilenceDialog'

const SilenceDialog = dynamic(() => import('@/features/health/findings/SilenceDialog'), { ssr: false })

const target = (f: { class: string; subject: string }) => ({ class: f.class, ...(f.subject ? { subject: f.subject } : {}) })
const same = (f: { class: string; subject: string }, v: { class: string; subject?: string } | undefined) => v?.class === f.class && (v.subject ?? '') === f.subject

export interface FindingActions {
  canManage: boolean
  busy: (f: { class: string; subject: string }) => boolean
  acknowledge: (f: Finding) => void
  silence: (f: Finding) => void
  turnBackOn: (f: { class: string; subject: string; title: string }) => void
}

export const useFindingActions = (canManage: boolean): { actions: FindingActions; dialog: React.ReactNode } => {
  const [silencing, setSilencing] = useState<SilenceTarget | null>(null)
  const ack = useAcknowledge()
  const back = useTurnBackOn()
  return {
    actions: {
      canManage,
      busy: f => (ack.isPending && same(f, ack.variables)) || (back.isPending && same(f, back.variables)),
      acknowledge: f =>
        ack.mutate(target(f), {
          onSuccess: () => notify.success(C.acknowledgedToast, f.class_title || f.title),
          onError: error => notify.error(error, C.acknowledgeFailed),
        }),
      silence: f => setSilencing({ class: f.class, subject: f.subject, title: f.class_title || f.title }),
      turnBackOn: f =>
        back.mutate(target(f), {
          onSuccess: () => notify.success(C.turnedBackOnToast(f.title)),
          onError: error => notify.error(error, C.turnBackOnFailed),
        }),
    },
    dialog: silencing ? <SilenceDialog target={silencing} open onOpenChange={open => !open && setSilencing(null)} /> : null,
  }
}

// The buttons that apply to a finding now, then the places its remedies name: not the page it stands on.
export const FindingControls = ({ finding, actions }: { finding: Finding; actions: FindingActions }) => {
  const controls = controlsFor(finding, actions.canManage)
  const busy = actions.busy(finding)
  const pathname = usePathname() ?? ''
  return (
    <>
      {controls.remedies.filter(remedy => !leadsHere(remedy.href, pathname)).map(remedy => (
        <Button key={remedy.id + remedy.href} size="sm" asChild>
          <Link href={remedy.href}>
            {remedy.label}
            <ArrowRightIcon aria-hidden />
          </Link>
        </Button>
      ))}
      {controls.acknowledge ? (
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => actions.acknowledge(finding)} title={C.acknowledgeHint}>
          <CheckIcon aria-hidden />
          {C.acknowledge}
        </Button>
      ) : null}
      {controls.silence ? (
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => actions.silence(finding)}>
          <BellOffIcon aria-hidden />
          {C.silence}
        </Button>
      ) : null}
      {controls.turnBackOn ? (
        <Button
          size="sm"
          variant="ghost"
          disabled={busy}
          onClick={() => actions.turnBackOn({ class: finding.class, subject: finding.subject, title: finding.class_title || finding.title })}>
          <BellIcon aria-hidden />
          {C.turnBackOn}
        </Button>
      ) : null}
    </>
  )
}
