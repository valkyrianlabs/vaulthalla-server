'use client'

import React, { useState } from 'react'
import { useWsMutation } from '@/lib/query'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Field, Input } from '@/components/ui/Field'
import { PEER_READS, peerLabel, type LinkedPeer } from './model'
import { PeerError } from './parts'

const permissions = [
  [1, 'Request API-only links to recommended publishers'],
  [2, 'Accept API-only links from introduced devices'],
  [4, 'Relay introductions between permitted links'],
] as const

export default function IntroductionDialog({ peer, close }: { peer: LinkedPeer; close: () => void }) {
  const [address, setAddress] = useState(peer.introduction_address ?? '')
  const [mask, setMask] = useState(peer.price_pair_permissions ?? 0)
  const [radius, setRadius] = useState(String(peer.price_pair_radius ?? 3))
  const automatic = peer.compared_by === 'price_policy'
  const save = useWsMutation('peer.introduction.set', {
    toPayload: (off: boolean) => ({
      peer: String(peer.id),
      address: off ? '' : address.trim(),
      price_pair_permissions: off ? 0 : mask,
      price_pair_radius: off ? 0 : Number(radius),
    }),
    invalidates: [...PEER_READS],
    onSuccess: close,
  })
  return (
    <Dialog open onOpenChange={open => !open && close()}>
      <DialogContent size="sm" title="Price introductions" description={peerLabel(peer)}>
        <form className="space-y-4" onSubmit={event => {
          event.preventDefault()
          save.mutate(false)
        }}>
          <Field label="This server’s device address" htmlFor="intro-address" hint="This peer can share the address with other price scrapers. Leave blank to keep it private.">
            <Input id="intro-address" required={Boolean(mask & 2)} placeholder="prices.example.org:36972" value={address} onChange={event => setAddress(event.target.value)} />
          </Field>
          {automatic ? (
            <p className="text-sm">Automatically paired devices cannot broker further automatic links.</p>
          ) : (
            <fieldset className="space-y-3 text-sm">
              <legend className="font-semibold">Automatic pairing through this peer</legend>
              <p className="text-fg-muted">
                Requires automatic pairing in Service discovery. Participating servers exchange device fingerprints.
                Each new link performs a direct handshake and can exchange signed prices only.
              </p>
              {permissions.map(([bit, label]) => (
                <label className="flex items-start gap-2" key={bit}>
                  <input type="checkbox" className="mt-1" checked={Boolean(mask & bit)} onChange={() => setMask(value => value ^ bit)} />
                  {label}
                </label>
              ))}
              <Field label="Pairing radius in hops" htmlFor="price-radius" hint="The lower of this and the server limit applies. Zero stops automatic pairing.">
                <Input id="price-radius" type="number" min={0} max={16} required value={radius} onChange={event => setRadius(event.target.value)} />
              </Field>
            </fieldset>
          )}
          <PeerError error={save.error} fallback="Could not save introduction settings" />
          <div className="flex justify-end gap-2">
            {(peer.introduction_address || Boolean(peer.price_pair_permissions)) && <Button type="button" variant="secondary" disabled={save.isPending} onClick={() => save.mutate(true)}>Turn off</Button>}
            <Button type="submit" variant="primary" loading={save.isPending}>Save</Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}
