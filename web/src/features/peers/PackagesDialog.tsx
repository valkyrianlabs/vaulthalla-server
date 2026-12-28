'use client'

import React, { useState } from 'react'
import { useWsMutation } from '@/lib/query'
import { useLinkOptions } from '@/features/shares/OpensAt'
import { Button } from '@/components/ui/Button'
import { SwitchRow } from '@/components/ui/Choice'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Field, Input } from '@/components/ui/Field'
import { NAME, THROUGH_SERVER } from '@/features/packages/name'
import { PEER_READS, peerLabel, type LinkedPeer } from './model'
import { PeerError } from './parts'

const ownAddress = () => (window.location.protocol === 'https:' ? window.location.origin : '')

// Who hands out whose packages (peer.packages.set). One server has the files, the other an address the recipients reach.
export default function PackagesDialog({ peer, close }: { peer: LinkedPeer; close: () => void }) {
  const now = peer.packages
  const name = peerLabel(peer)
  const [serves, setServes] = useState(Boolean(now?.serve_url))
  const own = useLinkOptions().data?.origin
  const [typed, setUrl] = useState(now?.serve_url ?? null)
  const url = typed ?? own ?? ownAddress()
  const [sends, setSends] = useState(Boolean(now?.send))
  const save = useWsMutation('peer.packages.set', {
    toPayload: (serve_url: string | null) => ({ peer: String(peer.id), serve_url, send: sends }),
    invalidates: [...PEER_READS, 'package.options', 'package.list', 'package.get'],
    onSuccess: close,
  })
  return (
    <Dialog open onOpenChange={open => !open && close()}>
      <DialogContent size="sm" title={`Links and ${NAME.many} through ${name}`} description={`One server has the files, the other an address people can reach. Downloads pass through it and are not stored there.`}>
        <form
          className="space-y-5"
          onSubmit={event => {
            event.preventDefault()
            save.mutate(serves ? url.trim() : null)
          }}>
          <SwitchRow
            id="peer-packages-send"
            label={`Let ${name} hand out links and ${NAME.many} of this server`}
            hint={
              <>
                Only those whose sender picks it, which takes the permission “{THROUGH_SERVER}”. Whoever runs {name} could read what passes through.
                {sends ? <span className="mt-1 block">{now?.offer_url ? `It hands them out at ${now.offer_url}.` : 'It has to be switched on there too.'}</span> : null}
              </>
            }
            checked={sends}
            onCheckedChange={setSends}
          />
          <div className="space-y-3">
            <SwitchRow
              id="peer-packages-serve"
              label={`Hand out links and ${NAME.many} of ${name} here`}
              hint={`This server passes the files on while ${name} is connected.`}
              checked={serves}
              onCheckedChange={setServes}
            />
            {serves ? (
              <Field label="Public address of this server" htmlFor="peer-packages-url" hint="Their links start with it. Links that are out there stop working when it changes.">
                <Input id="peer-packages-url" required placeholder="https://files.example.com" value={url} onChange={event => setUrl(event.target.value)} />
              </Field>
            ) : null}
          </div>
          <PeerError error={save.error} fallback="Could not save it" />
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={save.isPending}>
              Save
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}
