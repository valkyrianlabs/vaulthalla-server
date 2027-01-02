import React from 'react'
import Link from 'next/link'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { QueryState } from '@/components/ui/State'
import { FolderOpenIcon } from '@/components/ui/icons'
import { vaultTypeLabel } from '@/features/vaults/model'
import { VaultGlyph } from '@/features/vaults/parts'
import { opens, useReachedVaults, VAULT_POLL_MS } from '@/features/vaults/reach'
import { SyncTroubleSince } from '@/features/vaults/SyncTrouble'
import { syncTrouble } from '@/features/vaults/troubles'

// The Vaults page of an account that may view no vault as an admin: those a role opens to it, whether their syncs work, and the way
// to their files. Their own pages would refuse it. `empty`: what stands here when it reaches none.
export const ReachedVaults = ({ empty }: { empty: React.ReactNode }) => (
  <QueryState query={useReachedVaults(VAULT_POLL_MS)}>
    {vaults =>
      vaults.length ? (
        <ul className="panel divide-y divide-line/60" aria-label="Vaults you can reach">
          {[...vaults]
            .sort((a, b) => a.name.localeCompare(b.name))
            .map(v => {
              const trouble = v.is_active ? syncTrouble(v.sync_state) : null
              return (
                <li key={v.id} className="flex flex-wrap items-center gap-x-4 gap-y-2.5 px-4 py-3">
                  <VaultGlyph type={v.type} />
                  <span className="min-w-0 flex-1">
                    <span className="block text-sm font-medium break-words text-fg">{v.name}</span>
                    <span className="block text-xs text-fg-subtle">{vaultTypeLabel(v.type)}</span>
                  </span>
                  {/* On a phone under the name, with a line of its own. */}
                  {!v.is_active || trouble ? (
                    <span className="max-sm:order-last max-sm:w-full max-sm:pl-12">
                      {trouble ? <SyncTroubleSince vaultId={v.id} trouble={trouble} /> : <Badge tone="neutral">Inactive</Badge>}
                    </span>
                  ) : null}
                  {opens(v) ? (
                    <Button asChild variant="secondary" size="sm">
                      <Link href={`/files/${v.id}`} aria-label={`Open in Files: ${v.name}`}>
                        <FolderOpenIcon aria-hidden />
                        Open in Files
                      </Link>
                    </Button>
                  ) : (
                    <span className="text-xs text-fg-subtle">You can’t open its files</span>
                  )}
                </li>
              )
            })}
        </ul>
      ) : (
        empty
      )
    }
  </QueryState>
)
