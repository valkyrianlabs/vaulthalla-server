'use client'

import React, { useState } from 'react'
import dynamic from 'next/dynamic'
import { useWsMutation } from '@/lib/query'
import { formatBytes, formatRelative } from '@/lib/format'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { confirm } from '@/components/ui/Confirm'
import { Panel } from '@/components/ui/Panel'
import { StatusLine } from '@/components/ui/Notice'
import { notify } from '@/components/ui/Toast'
import { OPAQUE_MIRROR_COPY as C } from './copy'
import {
  actionFor,
  endNote,
  incompleteNote,
  OPAQUE_READS,
  PUBLISH_TEXT,
  lastErrorOf,
  mayEnd,
  nextAttemptOf,
  publishOf,
  publishReason,
  serverName,
  sideSentence,
  STATE_TEXT,
  waitsOnPerson,
  type OpaqueLink,
} from './model'
import { OpaqueError } from './parts'

// The end dialog loads only when someone ends a copy.
const EndOpaqueCopyDialog = dynamic(() => import('./EndOpaqueCopyDialog'), { ssr: false })

// Opaque copies (#554; ws mirror.opaque.*): the offers linked servers made this server (Accept or Decline, the boundary
// stated) and the open offers and links on either side (Cancel for one this server made that is not accepted yet; for
// an accepted copy this server is the key owner of, how publishing goes, when it is tried again, Sync now and End copy;
// Remove for a copy held here). Offering is the page's own dialog (OfferOpaqueDialog). Shown only while one is open.
// Every sentence is in copy.ts.
const OpaqueCopiesPanel = ({ links }: { links: OpaqueLink[] }) => {
  const [error, setError] = useState<{ error: unknown; fallback: string; side: 'core' | 'host' } | null>(null)
  const [ending, setEnding] = useState<OpaqueLink | null>(null)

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
  const sync = useWsMutation('mirror.opaque.sync', {
    toPayload: (l: OpaqueLink) => ({ link: l.id }),
    invalidates: [...OPAQUE_READS],
    onSuccess: data => notify.success(C.syncStarted(data.link.display_name)),
  })
  const remove = useWsMutation('mirror.opaque.remove', {
    toPayload: (l: OpaqueLink) => ({ link: l.id }),
    invalidates: [...OPAQUE_READS, 'vault.opaque.list'],
    onSuccess: data => notify.success(C.removed(data.link.display_name)),
  })
  const askRemove = async (l: OpaqueLink) => {
    if (!(await confirm({ title: C.removeTitle(l.display_name), description: C.removeBody(serverName(l)), confirmLabel: C.remove, tone: 'danger' }))) return
    setError(null)
    remove.mutate(l, { onError: e => setError({ error: e, fallback: C.removeFailed, side: 'host' }) })
  }
  const syncNow = (l: OpaqueLink) => {
    setError(null)
    sync.mutate(l, { onError: e => setError({ error: e, fallback: C.syncFailed, side: 'core' }) })
  }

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
    mutation.mutate(l, { onError: e => setError({ error: e, fallback, side: l.side }) })
  }

  const busy = (l: OpaqueLink) =>
    [accept, decline, cancel, sync, remove].some(m => m.isPending && m.variables?.id === l.id)
  const pending = links.filter(l => actionFor(l) === 'answer')
  const others = links.filter(l => actionFor(l) !== 'answer')

  const Row = ({ l }: { l: OpaqueLink }) => {
    const state = STATE_TEXT[l.state]
    const action = actionFor(l)
    const publish = publishOf(l)
    const reason = publish ? publishReason(publish) : null
    const next = publish ? nextAttemptOf(publish) : null
    const lastError = publish ? lastErrorOf(publish) : null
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
          {endNote(l) ? <p className="mt-1 text-xs text-fg-muted" data-testid={`opaque-copy-end-${l.id}`}>{endNote(l)}</p> : null}
          {publish ?
            <>
              <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-fg-subtle" data-testid={`opaque-copy-publish-${l.id}`}>
                <Badge tone={PUBLISH_TEXT[publish.state].tone} className="h-5 px-2 text-[11px]">
                  {PUBLISH_TEXT[publish.state].label}
                  {reason ? ` · ${reason}` : ''}
                </Badge>
                {publish.generation != null ? <span className="tabular">{C.generation(publish.generation, publish.chain_generation)}</span> : null}
                {publish.published_at != null ? <span>{C.lastPublished(formatRelative(publish.published_at))}</span> : null}
                {publish.objects_sent ? <span className="tabular">{C.sent(publish.objects_sent, formatBytes(publish.bytes_sent))}</span> : null}
                {next != null ?
                  <span data-testid={`opaque-copy-next-${l.id}`}>{C.nextAttempt(formatRelative(next), publish.attempts)}</span>
                : publish.not_before != null ?
                  <span>{C.retryAfter(formatRelative(publish.not_before))}</span>
                : null}
              </p>
              {lastError ? <p className="mt-1 break-words text-xs text-fg-muted" data-testid={`opaque-copy-error-${l.id}`}>{lastError}</p> : null}
              {waitsOnPerson(publish) ? <StatusLine tone="danger" className="mt-1 text-xs">{C.needsPerson}</StatusLine> : null}
              <p className="mt-1 text-xs text-fg-muted">{C.history}</p>
              {incompleteNote(publish) ? <StatusLine className="mt-1 text-xs" data-testid={`opaque-copy-incomplete-${l.id}`}>{incompleteNote(publish)}</StatusLine> : null}
            </>
          : null}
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
        : action === 'remove' ?
          <Button variant="ghost" size="sm" disabled={busy(l)} onClick={() => void askRemove(l)} data-testid={`opaque-copy-remove-${l.id}`}>
            {C.remove}
          </Button>
        : action === 'sync' ?
          <div className="flex items-center gap-2">
            <Button variant="ghost" size="sm" disabled={busy(l) || publish?.state === 'publishing'} loading={sync.isPending && sync.variables?.id === l.id} onClick={() => syncNow(l)} data-testid={`opaque-copy-sync-${l.id}`}>
              {C.syncNow}
            </Button>
            {mayEnd(l) ?
              <Button variant="ghost" size="sm" disabled={busy(l)} onClick={() => setEnding(l)} data-testid={`opaque-copy-end-open-${l.id}`}>
                {C.end}
              </Button>
            : null}
          </div>
        : null}
      </li>
    )
  }

  return (
    <>
      {pending.length ?
        <Panel title={C.pendingTitle} description={`${C.pendingDescription} ${C.noDataYet}`} className="mb-6" id="opaque-copy-offers">
          <OpaqueError error={error?.error} fallback={error?.fallback ?? ''} side={error?.side} className="mb-3" />
          <ul className="divide-y divide-line/60" data-testid="opaque-copy-offers">
            {pending.map(l => <Row key={l.id} l={l} />)}
          </ul>
        </Panel>
      : null}
      {others.length ?
        <Panel title={C.title} description={C.description} className="mt-6" id="opaque-copies">
          {pending.length ? null : <OpaqueError error={error?.error} fallback={error?.fallback ?? ''} side={error?.side} className="mb-3" />}
          <ul className="divide-y divide-line/60" data-testid="opaque-copies">
            {others.map(l => <Row key={l.id} l={l} />)}
          </ul>
        </Panel>
      : null}
      {ending ? <EndOpaqueCopyDialog link={ending} open onOpenChange={next => !next && setEnding(null)} /> : null}
    </>
  )
}

export default OpaqueCopiesPanel
