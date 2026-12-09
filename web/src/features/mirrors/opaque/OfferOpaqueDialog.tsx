'use client'

import React, { useId, useMemo, useState } from 'react'
import { useWsMutation } from '@/lib/query'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogClose, DialogContent } from '@/components/ui/Dialog'
import { Field, Input, Select } from '@/components/ui/Field'
import { Skeleton } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { useVaultList } from '@/features/vaults/hooks'
import { peerLabel, type LinkedPeer } from '@/features/peers/model'
import type { MirroredVault } from '@/features/mirrors/model'
import { OPAQUE_MIRROR_COPY as C } from './copy'
import { OPAQUE_READS, UNAVAILABLE_TEXT, offerPayload, offerVaults, parseRetention, whyUnavailable, type OpaqueLink } from './model'
import { OpaqueError } from './parts'

// Offer a vault as an opaque copy (mirror.opaque.offer): one of this server's vaults to one linked server whose hello
// names the opaque_copy feature, with an optional retention, after the boundary is stated in plain words. The server
// checks every precondition and refuses in its own terms (shown in copy.ts's words); the keys step-up bound to the vault
// runs through the shell's dialog. Loaded with next/dynamic from the Mirrors page and mounted only while open.
export default function OfferOpaqueDialog({
  open,
  onOpenChange,
  peers,
  links,
  mirrored,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  peers: LinkedPeer[]
  links: OpaqueLink[]
  mirrored: MirroredVault[]
}) {
  const ids = useId()
  const vaults = useVaultList()
  const choices = useMemo(() => offerVaults(vaults.data ?? [], mirrored), [vaults.data, mirrored])
  const [vaultId, setVaultId] = useState('')
  const [peerId, setPeerId] = useState('')
  const [retentionText, setRetentionText] = useState('')

  const vault = vaultId ? Number(vaultId) : null
  const verdicts = useMemo(
    () => peers.map(p => ({ peer: p, why: whyUnavailable(p, vault, links, mirrored) })),
    [peers, vault, links, mirrored],
  )
  const unavailable = verdicts.filter(v => v.why)
  const chosen = verdicts.find(v => String(v.peer.id) === peerId && !v.why)?.peer ?? null
  const retention = parseRetention(retentionText)

  const offer = useWsMutation<'mirror.opaque.offer', void>('mirror.opaque.offer', {
    toPayload: () => offerPayload(Number(vaultId), Number(peerId), retention.ok ? retention.value : undefined),
    invalidates: [...OPAQUE_READS],
    onSuccess: data => {
      notify.success(C.offered(data.link.display_name, chosen ? peerLabel(chosen) : C.unnamedServer), C.offeredHint)
      onOpenChange(false)
    },
  })
  const ready = Boolean(vault && chosen && retention.ok)
  const server = chosen ? peerLabel(chosen) : C.unnamedServer

  return (
    <Dialog open={open} onOpenChange={next => (offer.isPending ? undefined : onOpenChange(next))}>
      <DialogContent
        title={C.offerTitle}
        description={C.offerDescription}
        size="md"
        data-testid="opaque-offer-dialog"
        footer={
          <>
            <DialogClose asChild>
              <Button variant="ghost">Cancel</Button>
            </DialogClose>
            <Button type="submit" form={`${ids}-form`} variant="primary" loading={offer.isPending} disabled={!ready} data-testid="opaque-offer-submit">
              {C.offerSubmit}
            </Button>
          </>
        }>
        <form
          id={`${ids}-form`}
          noValidate
          className="space-y-4"
          onSubmit={event => {
            event.preventDefault()
            if (ready) offer.mutate()
          }}>
          <Field label={C.offerVault} htmlFor={`${ids}-vault`} hint={choices.length ? C.offerVaultHint : undefined}>
            {vaults.isPending ?
              <Skeleton className="h-9" />
            : choices.length ?
              <Select id={`${ids}-vault`} value={vaultId} onChange={e => setVaultId(e.target.value)} autoFocus data-testid="opaque-offer-vault">
                <option value="">{C.offerChoose}</option>
                {choices.map(v => (
                  <option key={v.id} value={v.id}>
                    {v.name}
                  </option>
                ))}
              </Select>
            : <p className="text-sm text-fg-subtle">{C.offerVaultNone}</p>}
          </Field>
          <Field label={C.offerServer} htmlFor={`${ids}-peer`} hint={C.offerServerHint}>
            <Select id={`${ids}-peer`} value={chosen ? peerId : ''} onChange={e => setPeerId(e.target.value)} data-testid="opaque-offer-peer">
              <option value="">{C.offerChoose}</option>
              {verdicts.map(({ peer, why }) => (
                <option key={peer.id} value={peer.id} disabled={Boolean(why)}>
                  {why ? C.offerUnavailable(peerLabel(peer)) : peerLabel(peer)}
                </option>
              ))}
            </Select>
          </Field>
          {unavailable.length ?
            <div className="text-xs text-fg-subtle" data-testid="opaque-offer-unavailable">
              <p>{C.offerUnavailableTitle}</p>
              <ul className="mt-1 list-disc space-y-0.5 pl-5">
                {unavailable.map(({ peer, why }) => (
                  <li key={peer.id} data-testid={`opaque-offer-unavailable-${peer.id}`}>
                    <span className="font-medium text-fg-muted">{peerLabel(peer)}</span>: {why ? UNAVAILABLE_TEXT[why] : null}
                  </li>
                ))}
              </ul>
            </div>
          : null}
          <Field
            label={C.offerRetention}
            htmlFor={`${ids}-retention`}
            hint={C.offerRetentionHint}
            error={retention.ok ? undefined : C.offerRetentionInvalid}>
            <Input
              id={`${ids}-retention`}
              inputMode="numeric"
              value={retentionText}
              onChange={e => setRetentionText(e.target.value)}
              className="max-w-32"
              data-testid="opaque-offer-retention"
            />
          </Field>
          <div className="space-y-3 rounded-control border border-line px-3 py-2.5 text-sm" data-testid="opaque-offer-boundary">
            <div>
              <p className="font-medium text-fg">{C.offerHoldsTitle(server)}</p>
              <ul className="mt-1 list-disc space-y-0.5 pl-5 text-fg-muted">
                {C.offerHolds.map(line => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
            </div>
            <div>
              <p className="font-medium text-fg">{C.offerNeverTitle(server)}</p>
              <ul className="mt-1 list-disc space-y-0.5 pl-5 text-fg-muted">
                {C.offerNever.map(line => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
            </div>
            <p className="text-xs text-fg-subtle">{C.offerHistory}</p>
          </div>
          <OpaqueError error={offer.error} fallback={C.offerFailed} />
        </form>
      </DialogContent>
    </Dialog>
  )
}
