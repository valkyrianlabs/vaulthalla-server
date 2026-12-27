'use client'

import React from 'react'
import { useWs, useWsMutation } from '@/lib/query'
import { SwitchRow } from '@/components/ui/Choice'
import { Panel } from '@/components/ui/Panel'
import { QueryState } from '@/components/ui/State'

// Account → Uploads: the question before an upload replaces a file (files/upload/ReplaceDialog). It can be switched off
// there, and on again here; the server keeps the choice, so it holds in every browser and in Vaulthalla Desktop.
export const UploadsPanel = () => {
  const query = useWs('fs.replace.ask.get', {})
  const set = useWsMutation('fs.replace.ask.set', { invalidates: ['fs.replace.ask.get'] })
  return (
    <Panel title="Uploads" description="For your account, in every browser and in Vaulthalla Desktop.">
      <QueryState query={query}>
        {({ ask }) => (
          <SwitchRow
            id="ask-before-replace"
            label="Ask before an upload replaces a file"
            hint="Without the question, the file that was there goes to the trash. Where the trash can’t keep it, you are asked once more in that vault. Vaults that keep versions never ask."
            checked={set.isPending ? set.variables.ask : ask}
            onCheckedChange={next => set.mutate({ ask: next })}
            disabled={set.isPending}
          />
        )}
      </QueryState>
    </Panel>
  )
}
