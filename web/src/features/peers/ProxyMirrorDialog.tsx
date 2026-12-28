'use client'

import React, { useState } from 'react'
import { useWsMutation } from '@/lib/query'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { PROXY, ProxySwitches, useOwnAddresses, type Choice } from './proxyMirror'
import { directionText, peerLabel, type LinkedPeer } from './model'
import { PeerError } from './parts'

// Which of two linked servers hands out the other's links and gifts (peer.proxy.set). One has the files, the other an address that
// people reach.
export default function ProxyMirrorDialog({ peer, close }: { peer: LinkedPeer; close: () => void }) {
  const now = peer.proxy_mirror
  const name = peerLabel(peer)
  const [choice, setChoice] = useState<Choice>({ allow: Boolean(now?.allow), serve: Boolean(now?.serve) })
  const own = useOwnAddresses()
  const save = useWsMutation('peer.proxy.set', {
    // Only what was changed: a question of the other server that nobody touched stays one.
    toPayload: (wanted: Choice) => ({
      peer: String(peer.id),
      ...(wanted.allow !== Boolean(now?.allow) ? { allow: wanted.allow } : {}),
      ...(wanted.serve !== Boolean(now?.serve) ? { serve: wanted.serve } : {}),
    }),
    invalidates: PROXY.reads,
    onSuccess: close,
  })
  const stops = (now?.allow && !choice.allow) || (now?.serve && !choice.serve)
  return (
    <Dialog open onOpenChange={open => !open && close()}>
      <DialogContent size="sm" title={`${PROXY.name} with ${name}`} description="One server hands out links and gifts of the other at its public address. It passes the files on and keeps nothing.">
        <form
          className="space-y-4"
          onSubmit={event => {
            event.preventDefault()
            save.mutate(choice)
          }}>
          <ProxySwitches
            name={name}
            value={choice}
            onChange={setChoice}
            own={own}
            allowNow={directionText(name, 'allow', choice.allow, now)}
            serveNow={directionText(name, 'serve', choice.serve, now)}
          />
          {stops ? <p className="text-xs text-warn">Links that go this way stop opening as soon as you save, and downloads that are running end.</p> : null}
          <PeerError error={save.error} fallback="Could not change it" />
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={save.isPending} disabled={(choice.serve && !now?.serve && !own?.length) || (choice.allow === Boolean(now?.allow) && choice.serve === Boolean(now?.serve))}>
              Save
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}
