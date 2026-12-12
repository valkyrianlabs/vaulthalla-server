'use client'

import React, { useState } from 'react'
import { useWsMutation } from '@/lib/query'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Field, Input } from '@/components/ui/Field'
import { PEER_READS, peerLabel, type LinkedPeer } from './model'
import { PeerError } from './parts'

export default function IntroductionDialog({ peer, close }: { peer: LinkedPeer; close: () => void }) {
  const [address, setAddress] = useState(peer.introduction_address ?? '')
  const save = useWsMutation('peer.introduction.set', {
    toPayload: (value: string) => ({ peer: String(peer.id), address: value }),
    invalidates: [...PEER_READS],
    onSuccess: close,
  })
  return (
    <Dialog open onOpenChange={open => !open && close()}>
      <DialogContent size="sm" title="Price scraper introductions" description="Choose which address other operators can see.">
        <form className="space-y-4" onSubmit={event => {
          event.preventDefault()
          if (address.trim()) save.mutate(address.trim())
        }}>
          <p className="text-sm">
            Allow <strong>{peerLabel(peer)}</strong> to pass this server’s device address to its directly linked price scrapers.
            This stays on until you turn it off or unlink. Each new link still needs approval on both servers.
          </p>
          <Field label="This server’s address and port" htmlFor="intro-address" hint="Use an address you want those operators to know.">
            <Input id="intro-address" placeholder="prices.example.org:36972" value={address} onChange={event => setAddress(event.target.value)} />
          </Field>
          <PeerError error={save.error} fallback="Could not save introduction settings" />
          <div className="flex justify-end gap-2">
            {peer.introduction_address && <Button type="button" variant="secondary" disabled={save.isPending} onClick={() => save.mutate('')}>Turn off</Button>}
            <Button type="submit" variant="primary" loading={save.isPending} disabled={!address.trim() || address.trim() === peer.introduction_address}>Allow introductions</Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}
