'use client'

import React from 'react'
import { useWs } from '@/lib/query'
import { Badge } from '@/components/ui/Badge'
import { Spinner } from '@/components/ui/Spinner'
import type { Entry } from '@/features/files/entries'
import { copyState, type RemoteCopy } from '@/models/localSpace'

// Where a file of an S3 vault is: on this server, and what each bucket has of it (fs.metadata `remotes`; no bucket is
// asked).
const BucketStates = ({ vaultId, entry }: { vaultId: number; entry: Entry }) => {
  const meta = useWs('fs.metadata', { vault_id: vaultId, path: entry.path }, { retry: false })
  const at = meta.data?.entry as { on_disk?: boolean; kept?: boolean; remotes?: RemoteCopy[] } | undefined
  if (meta.error) return null
  const here = at?.on_disk ?? entry.onServer
  return (
    <section className="border-line mt-5 border-t pt-4" aria-label="Where this file is" data-testid="bucket-states">
      <h3 className="text-fg text-sm font-medium">Where this file is</h3>
      <ul className="mt-2.5 space-y-2 text-sm">
        <Place name="This server" text={here ? (at?.kept ?? entry.kept) ? 'Yes, kept' : 'Yes' : 'No'} tone={here ? 'ok' : 'neutral'} />
        {(at?.remotes ?? []).map(copy => {
          const { text, tone } = copyState(copy)
          return <Place key={copy.id} name={`Bucket “${copy.name}”`} text={text} tone={tone} />
        })}
      </ul>
      {meta.isPending ? <Spinner className="mt-2 size-4" label="Loading" /> : null}
    </section>
  )
}

const Place = ({ name, text, tone }: { name: string; text: string; tone: React.ComponentProps<typeof Badge>['tone'] }) => (
  <li className="flex items-center justify-between gap-4">
    <span className="text-fg-muted min-w-0 truncate">{name}</span>
    <Badge tone={tone}>{text}</Badge>
  </li>
)

export default BucketStates
