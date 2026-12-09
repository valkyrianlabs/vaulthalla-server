'use client'

import React, { useState } from 'react'
import { useWsMutation } from '@/lib/query'
import { formatBytes, formatRelative } from '@/lib/format'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { confirm } from '@/components/ui/Confirm'
import { Panel } from '@/components/ui/Panel'
import { notify } from '@/components/ui/Toast'
import { PeerError } from '@/features/peers/parts'
import { OPAQUE_MIRROR_COPY as C } from './copy'
import { actionFor, OPAQUE_READS, serverName, sideSentence, STATE_TEXT, type OpaqueLink } from './model'

// Opaque copies (#554; ws mirror.opaque.*): the offers linked servers made this server (Accept or Decline, the boundary
// stated) and the open offers and links on either side (Cancel for one this server made that is not accepted yet).
// Offering is `vh mirror opaque offer` for now. Shown only while one is open. Every sentence is in copy.ts.
const OpaqueCopiesPanel = ({ links }: { links: OpaqueLink[] }) => {
  const [error, setError] = useState<{ error: unknown; fallback: string } | null>(null)

  const accept = useWsMutation('mirror.opaque.accept', {
    toPayload: (l: OpaqueLink) => ({ link: l.id }),
    invalidates: [...OPAQUE_READS, 'vault.opaque.list'],
    onSuccess: data => notify.success(C.accepted(data.link.display_name), C.acceptedHint),
  })
  const decline = useWsMutation('mirror.opaque.decline', {
    toPayload: (l: OpaqueLink) => ({ link: l.id }),
    invalidates: [...OPAQUE_READS],
    onSuccess: data => notify.success(C.declined(data.link.display_name)),
  })
  const cancel = useWsMutation('mirror.opaque.cancel', {
    toPayload: (l: OpaqueLink) => ({ link: l.id }),
    invalidates: [...OPAQUE_READS],
    onSuccess: data => notify.success(C.cancelled(data.link.display_name)),
  })

  const ask = async (l: OpaqueLink, what: 'accept' | 'decline' | 'cancel') => {
    const server = serverName(l)
    const text =
      what === 'accept' ? { title: C.acceptTitle(l.display_name), description: C.acceptBody(server), confirmLabel: C.accept, tone: 'primary' as const }
      : what === 'decline' ? { title: C.declineTitle(l.display_name), description: C.declineBody(server), confirmLabel: C.decline, tone: 'danger' as const }
      : { title: C.cancelTitle(l.display_name), description: C.cancelBody(server), confirmLabel: C.cancel, cancelLabel: C.keepOffer, tone: 'danger' as const }
    if (!(await confirm(text))) return
    setError(null)
    const mutation = what === 'accept' ? accept : what === 'decline' ? decline : cancel
    const fallback = what === 'accept' ? C.acceptFailed : what === 'decline' ? C.declineFailed : C.cancelFailed
    mutation.mutate(l, { onError: e => setError({ error: e, fallback }) })
  }

  const busy = (l: OpaqueLink) =>
    [accept, decline, cancel].some(m => m.isPending && m.variables?.id === l.id)
  const pending = links.filter(l => actionFor(l) === 'answer')
  const others = links.filter(l => actionFor(l) !== 'answer')

  const Row = ({ l }: { l: OpaqueLink }) => {
    const state = STATE_TEXT[l.state]
    const action = actionFor(l)
    return (
      <li className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0" data-testid="opaque-copy">
        <div className="min-w-0">
          <p className="text-sm text-fg">
            <span className="font-medium">{l.display_name}</span> <span className="text-fg-subtle">{sideSentence(l)}</span>
          </p>
          <p className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-fg-subtle">
            <Badge tone={state.tone} className="h-5 px-2 text-[11px]">
              {state.label}
              {l.told ? '' : ` · ${C.notToldYet}`}
            </Badge>
            <span className="tabular">{C.size(formatBytes(l.size_bytes))}</span>
            <span>{C.retention(l.retention)}</span>
            <span className="font-mono" title={l.owner_key_fingerprint}>{C.fingerprint(l.owner_key_fingerprint)}</span>
            {l.state === 'pending' || l.state === 'offered' ? <span>{C.expires(formatRelative(l.expires_at))}</span> : null}
          </p>
          {action === 'answer' ? <p className="mt-1 text-xs text-fg-muted">{C.boundary}</p> : null}
        </div>
        {action === 'answer' ?
          <div className="flex items-center gap-2">
            <Button variant="ghost" size="sm" disabled={busy(l)} onClick={() => void ask(l, 'decline')} data-testid={`opaque-copy-decline-${l.id}`}>
              {C.decline}
            </Button>
            <Button variant="primary" size="sm" disabled={busy(l)} loading={accept.isPending && accept.variables?.id === l.id} onClick={() => void ask(l, 'accept')} data-testid={`opaque-copy-accept-${l.id}`}>
              {C.accept}
            </Button>
          </div>
        : action === 'cancel' ?
          <Button variant="ghost" size="sm" disabled={busy(l)} onClick={() => void ask(l, 'cancel')} data-testid={`opaque-copy-cancel-${l.id}`}>
            {C.cancel}
          </Button>
        : null}
      </li>
    )
  }

  return (
    <>
      {pending.length ?
        <Panel title={C.pendingTitle} description={`${C.pendingDescription} ${C.noDataYet}`} className="mb-6" id="opaque-copy-offers">
          <PeerError error={error?.error} fallback={error?.fallback ?? ''} className="mb-3" />
          <ul className="divide-y divide-line/60" data-testid="opaque-copy-offers">
            {pending.map(l => <Row key={l.id} l={l} />)}
          </ul>
        </Panel>
      : null}
      {others.length ?
        <Panel title={C.title} description={C.description} className="mt-6" id="opaque-copies">
          {pending.length ? null : <PeerError error={error?.error} fallback={error?.fallback ?? ''} className="mb-3" />}
          <ul className="divide-y divide-line/60" data-testid="opaque-copies">
            {others.map(l => <Row key={l.id} l={l} />)}
          </ul>
        </Panel>
      : null}
    </>
  )
}

export default OpaqueCopiesPanel
