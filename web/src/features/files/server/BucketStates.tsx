'use client'

import React from 'react'
import { useWs } from '@/lib/query'
import { Badge } from '@/components/ui/Badge'
import { Spinner } from '@/components/ui/Spinner'
import type { Entry } from '@/features/files/entries'
import type { LocalSetting } from '@/models/localSetting'
import { copyState, reasonText, type RemoteCopy } from '@/models/localSpace'

// Where a file of an S3 vault is: on this server, and what each bucket has of it (fs.metadata `remotes`; no bucket is
// asked).
const BucketStates = ({ vaultId, entry }: { vaultId: number; entry: Entry }) => {
  const meta = useWs('fs.metadata', { vault_id: vaultId, path: entry.path }, { retry: false })
  const at = meta.data?.entry as { on_disk?: boolean; kept?: boolean; local_setting?: LocalSetting; remotes?: RemoteCopy[] } | undefined
  const here = at?.on_disk ?? entry.onServer
  const setting = at?.local_setting ?? entry.localSetting
  const going = Boolean(here && setting === 'bucket')
  const view = useWs('fs.keep.show', { vault_id: vaultId, path: entry.path }, { retry: false, enabled: going, select: data => data.view })
  if (meta.error) return null
  const kept = at?.kept ?? entry.kept ?? setting === 'keep'
  const why = going ? view.data?.stays?.[0] : undefined
  return (
    <section className="border-line mt-5 border-t pt-4" aria-label="Where this file is" data-testid="bucket-states">
      <h3 className="text-fg text-sm font-medium">Where this file is</h3>
      <ul className="mt-2.5 space-y-2 text-sm">
        <Place name="This server" text={!here ? 'No' : kept ? 'Yes, kept' : going ? 'Yes, for now' : 'Yes'} tone={here ? 'ok' : 'neutral'} />
        {(at?.remotes ?? []).map(copy => {
          const { text, tone } = copyState(copy)
          return <Place key={copy.id} name={`Bucket “${copy.name}”`} text={text} tone={tone} />
        })}
      </ul>
      {going ?
        <p className="text-fg-subtle mt-2.5 text-xs">
          It is set to “Only in the bucket” and leaves this server by itself{why ? `. For now it stays: ${reasonText(why)}` : ' once the buckets are proven to have it'}.
        </p>
      : null}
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
