'use client'

import React, { useState } from 'react'
import { useWs } from '@/lib/query'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Button } from '@/components/ui/Button'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/PanelTabs'
import type { Entry } from '@/features/files/entries'
import { NAME } from '@/features/packages/name'
import { LinkForm, type MadeLink } from '@/features/shares/LinkForm'
import { OneTimeUrl } from '@/features/shares/OneTimeUrl'
import { ShareLinkList, SharingNotice } from '@/features/shares/ShareLinks'
import { IdentityWarnings } from '@/features/vaults/identity/IdentityWarnings'
import { useSharingPolicy } from '@/features/shares/policy'

// Every link to a file or folder is made here. Several things at once, or a message with them, is a gift (design/sharing/links.md).
export const ShareDialog = ({ vaultId, target, onGift, onClose }: { vaultId: number; target: Entry; onGift?: () => void; onClose: () => void }) => {
  const [made, setMade] = useState<MadeLink | null>(null)
  const [tab, setTab] = useState('new')
  // The vault's links (the Existing links tab reads the same): their warnings say when the vault needs an identity
  // check that links bypass (design/core/identity-gates.md), before a link is made.
  const vaultWarnings = useWs('share.link.list', { vault_id: vaultId, limit: 500 }, { select: d => d.warnings ?? [] })
  // Only the kinds of link the operator allows (sharing.*); the daemon refuses the rest anyway.
  const policy = useSharingPolicy()

  return (
    <Dialog open onOpenChange={open => !open && onClose()}>
      <DialogContent size="lg" title={`Share “${target.name || 'this folder'}”`} description={target.path}>
        <Tabs value={tab} onValueChange={setTab}>
          <TabsList>
            <TabsTrigger value="new">New link</TabsTrigger>
            <TabsTrigger value="existing">Existing links</TabsTrigger>
          </TabsList>
          <TabsContent value="new">
            {made ? (
              <div className="space-y-4">
                <IdentityWarnings warnings={made.warnings} />
                <OneTimeUrl url={made.url} sees={made.sees} place={made.place} />
                <div className="flex justify-end gap-2">
                  <Button variant="ghost" onClick={() => setMade(null)}>
                    Create another
                  </Button>
                  <Button variant="primary" onClick={onClose}>
                    Done
                  </Button>
                </div>
              </div>
            ) : policy.loaded && !policy.modes.length ? (
              <div className="space-y-4">
                <SharingNotice />
                <div className="flex justify-end">
                  <Button variant="ghost" onClick={onClose}>
                    Close
                  </Button>
                </div>
              </div>
            ) : (
              <LinkForm
                vaultId={vaultId}
                target={{ id: target.id, name: target.name, path: target.path, isDirectory: target.kind === 'dir', size: target.size }}
                onMade={setMade}
                onCancel={onClose}>
                <IdentityWarnings warnings={vaultWarnings.data} />
                {onGift ? (
                  <p className="text-[13px] text-fg-subtle">
                    Several things at once, or a message with it?{' '}
                    <button type="button" className="text-accent-text hover:underline" onClick={onGift}>
                      Make a {NAME.one}
                    </button>
                  </p>
                ) : null}
              </LinkForm>
            )}
          </TabsContent>
          <TabsContent value="existing">
            <ShareLinkList vaultId={vaultId} rootEntryId={target.id} emptyText="No links for this item yet." />
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  )
}
