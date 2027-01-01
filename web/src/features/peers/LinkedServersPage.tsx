'use client'

import React, { useState } from 'react'
import dynamic from 'next/dynamic'
import { useWs } from '@/lib/query'
import { useCalled } from '@/components/shell/commandPaletteStore'
import { PageHeader } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { EmptyState, QueryState } from '@/components/ui/State'
import { LinkIcon, PlusIcon, ServerIcon } from '@/components/ui/icons'
import { PEERS_COPY } from '@/features/peers/copy'
import { PeersGate, PeersTabs } from '@/features/peers/Gate'
import { PeerTable } from '@/features/peers/PeerTable'
import { ProxyRequests } from '@/features/peers/proxyMirror'

const SharedThrough = dynamic(() => import('@/features/peers/SharedThrough').then(m => m.SharedThrough), { ssr: false })

// The two pairing dialogs (Radix Dialog, their pollers, the number matching) load only when someone opens one.
const AcceptLinkDialog = dynamic(() => import('@/features/peers/AcceptLinkDialog'), { ssr: false })
const LinkServerDialog = dynamic(() => import('@/features/peers/LinkServerDialog'), { ssr: false })

// /linked-servers (design/peers/link.md, "Three ways to drive it": the web console). Super admins only: anyone else
// gets a denial here, and the nav has no entry. The same operations as `vh peer`; the daemon decides everything.
export const LinkedServersPage = () => (
  <PeersGate>
    <LinkedServers />
  </PeersGate>
)

type Open = 'accept' | 'link' | null

const LinkedServers = () => {
  const [open, setOpen] = useState<Open>(null)
  // Health moves on its own (connections come and go): a light poll, paused in hidden tabs.
  const list = useWs('peer.list', { all: true }, { refetchInterval: 15_000 })
  useCalled(what => {
    const dialog = ({ 'link-server': 'link', 'accept-link': 'accept' } as const)[what]
    if (dialog) setOpen(dialog)
    return Boolean(dialog)
  })
  const onOpenChange = (next: boolean) => !next && setOpen(null)
  return (
    <div className="w-full">
      <PageHeader
        title={PEERS_COPY.title}
        description={
          <>
            {PEERS_COPY.description}{' '}
            <span data-testid="peers-purpose">{PEERS_COPY.purpose}</span>
          </>
        }
        actions={
          <>
            <Button variant="secondary" onClick={() => setOpen('accept')} data-testid="peers-accept-open">
              <PlusIcon aria-hidden />
              {PEERS_COPY.acceptAction}
            </Button>
            <Button variant="primary" onClick={() => setOpen('link')} data-testid="peers-link-open">
              <LinkIcon aria-hidden />
              {PEERS_COPY.linkAction}
            </Button>
          </>
        }
        className="mb-4"
      />
      <PeersTabs />
      <QueryState query={list}>
        {data => (
          <>
            <ProxyRequests peers={data.peers} />
            <PeerTable
              peers={data.peers}
              empty={<EmptyState icon={ServerIcon} title={PEERS_COPY.emptyTitle} description={PEERS_COPY.emptyBody} />}
            />
            <SharedThrough />
          </>
        )}
      </QueryState>
      {open === 'accept' ? <AcceptLinkDialog open onOpenChange={onOpenChange} /> : null}
      {open === 'link' ? <LinkServerDialog open onOpenChange={onOpenChange} /> : null}
    </div>
  )
}
