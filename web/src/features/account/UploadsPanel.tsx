'use client'

import React from 'react'
import { useWs, useWsMutation } from '@/lib/query'
import { Button } from '@/components/ui/Button'
import { SwitchRow } from '@/components/ui/Choice'
import { Panel } from '@/components/ui/Panel'
import { QueryState } from '@/components/ui/State'

// Account → Uploads: the question before an upload replaces a file (files/upload/ReplaceDialog). It can be switched off
// there, for the account and for single vaults, and on again here; the server keeps the choice, so it holds in every
// browser and in Vaulthalla Desktop.
export const UploadsPanel = () => {
  const query = useWs('fs.replace.ask.get', {})
  const set = useWsMutation('fs.replace.ask.set', { invalidates: ['fs.replace.ask.get'] })
  return (
    <Panel title="Uploads" description="For your account, in every browser and in Vaulthalla Desktop.">
      <QueryState query={query}>
        {({ ask, vaults }) => (
          <>
            <SwitchRow
              id="ask-before-replace"
              label="Ask before an upload replaces a file"
              hint="Without the question, the file that was there goes to the trash. Where the trash can’t keep it, you are asked once more in that vault. Vaults that keep versions never ask."
              checked={set.isPending && !set.variables.vault_id ? set.variables.ask : ask}
              onCheckedChange={next => set.mutate({ ask: next })}
              disabled={set.isPending}
            />
            {!ask && vaults.length ? (
              <div className="border-line mt-4 border-t pt-4" data-testid="unasked-vaults">
                <p className="text-fg text-sm font-medium">Never asked in these vaults</p>
                <p className="text-fg-subtle mt-0.5 text-xs">Not even where the trash can’t keep the old file and it is gone for good.</p>
                <ul className="divide-line mt-2 divide-y">
                  {vaults.map(v => (
                    <li key={v.vault_id} className="flex items-center justify-between gap-4 py-2">
                      <span className="text-fg min-w-0 truncate text-sm">{v.vault_name}</span>
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={set.isPending}
                        aria-label={`Ask me again in ${v.vault_name}`}
                        onClick={() => set.mutate({ ask: true, vault_id: v.vault_id })}>
                        Ask again
                      </Button>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </>
        )}
      </QueryState>
    </Panel>
  )
}
