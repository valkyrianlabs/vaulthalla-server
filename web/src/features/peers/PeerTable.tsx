'use client'

import React, { useMemo, useState } from 'react'
import dynamic from 'next/dynamic'
import { useWsMutation } from '@/lib/query'
import { formatDateTime, formatRelative } from '@/lib/format'
import { DataTable, type Column } from '@/components/ui/DataTable'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { Checkbox } from '@/components/ui/Choice'
import { IconButton } from '@/components/ui/IconButton'
import { Label } from '@/components/ui/Field'
import { confirm } from '@/components/ui/Confirm'
import { notify } from '@/components/ui/Toast'
import { BanIcon, PenIcon } from '@/components/ui/icons'
import { COMPARED_BY, PEERS_COPY } from '@/features/peers/copy'
import {
  hostPort,
  scraperSuggestions,
  type LinkTarget,
  PEER_READS,
  byStatus,
  groupHex,
  healthText,
  offerText,
  peerLabel,
  proxyLabel,
  peerVersion,
  shortKey,
  shortNodeId,
  trustLabel,
  type LinkedPeer,
} from '@/features/peers/model'
import { CopyIconButton } from '@/components/ui/Copy'
import { PeerError } from '@/features/peers/parts'

// Mounted only while renaming (Radix Dialog stays out of the route's first load).
const LinkDialog = dynamic(() => import('@/features/peers/LinkServerDialog'), { ssr: false })
const IntroductionDialog = dynamic(() => import('@/features/peers/IntroductionDialog'), { ssr: false })
const ProxyMirrorDialog = dynamic(() => import('@/features/peers/ProxyMirrorDialog'), { ssr: false })
const RenamePeerDialog = dynamic(() => import('@/features/peers/RenamePeerDialog'), { ssr: false })

const when = (unix: number) => formatRelative(unix)

// One peer, closed: its name, how far it is trusted, its state, and one line on how the two are connected.
const Summary = ({ peer }: { peer: LinkedPeer }) => {
  const h = healthText(peer, when)
  return (
    <span className="block min-w-0 py-1">
      <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="max-w-full truncate font-medium text-fg" data-testid="peer-name">
          {peerLabel(peer)}
        </span>
        <Badge tone={h.tone} dot className="h-5 px-2 text-[11px]" title={peer.revoked && peer.revoked_at ? `Unlinked ${formatDateTime(peer.revoked_at)}` : undefined}>
          <span data-testid="peer-health-label">{h.label}</span>
        </Badge>
        {peer.revoked ? null : (
          <span className="text-xs text-fg-subtle" title={peer.api_only ? trustLabel('api') : undefined}>
            {peer.api_only ? 'API only' : 'Full trust'}
          </span>
        )}
      </span>
      <span className="mt-0.5 block text-xs text-fg-subtle sm:truncate" title={h.line} data-testid="peer-health-line">
        {h.line}
      </span>
    </span>
  )
}

const Fact = ({ term, children }: { term: string; children: React.ReactNode }) => (
  <>
    <dt className="text-fg-subtle">{term}</dt>
    <dd className="min-w-0 break-words text-fg-muted">{children}</dd>
  </>
)

// The same peer, open: everything else there is to know, and what can be agreed with it.
const Detail = ({ peer, children }: { peer: LinkedPeer; children: React.ReactNode }) => {
  const h = healthText(peer, when)
  const offers = peer.health.price_offers ?? []
  return (
    <div className="space-y-4" data-testid="peer-detail">
      <div className="grid gap-x-10 gap-y-4 text-sm lg:grid-cols-2">
        <dl className="grid grid-cols-[8.5rem_1fr] content-start gap-x-4 gap-y-2" data-testid="peer-health-facts">
          {h.facts.map(([term, text]) => (
            <Fact key={term} term={term}>
              {text}
            </Fact>
          ))}
          {offers.length ? (
            <Fact term="Prices from">
              <ul className="space-y-1" data-testid="peer-prices">
                {offers.map(offer => (
                  <li key={offer.publisher_id} title={offer.publisher_id}>
                    <code className="font-mono text-xs">{shortNodeId(offer.publisher_id)}</code> <span className="text-fg-subtle">{offerText(offer)}</span>
                  </li>
                ))}
              </ul>
            </Fact>
          ) : null}
        </dl>
        <dl className="grid grid-cols-[8.5rem_1fr] content-start gap-x-4 gap-y-2">
          <Fact term="Runs">{peerVersion(peer) ? `Vaulthalla ${peerVersion(peer)}` : 'It hasn’t said yet'}</Fact>
          <Fact term="Linked">
            <span title={formatDateTime(peer.linked_at)} data-testid="peer-linked-at">
              {formatRelative(peer.linked_at)}
            </span>
          </Fact>
          <Fact term="Code compared by">
            <span data-testid="peer-compared-by">{COMPARED_BY[peer.compared_by] ?? peer.compared_by}</span>
          </Fact>
          <Fact term="Server ID">
            <code className="font-mono text-xs" title={peer.node_id} data-testid="peer-node">
              {shortNodeId(peer.node_id)}
            </code>
          </Fact>
          <Fact term="Key">
            <span className="inline-flex max-w-full items-center gap-1">
              <code className="truncate font-mono text-xs" title={groupHex(peer.spki_sha256)} data-testid="peer-key">
                {groupHex(shortKey(peer.spki_sha256))}
              </code>
              <CopyIconButton text={peer.spki_sha256} label={`Copy ${peerLabel(peer)}’s key`} className="size-7 -my-1.5" />
            </span>
          </Fact>
        </dl>
      </div>
      {peer.revoked ? null : <div className="flex flex-wrap gap-2">{children}</div>}
    </div>
  )
}

// The linked servers (peer.list {all: true}): name, node id, key, how the code was compared, when it was linked and the
// link's live health; rename and unlink. Unlinked rows stay listed behind a switch, as `vh peer list --all` shows them.
export const PeerTable = ({ peers, empty }: { peers: LinkedPeer[]; empty: React.ReactNode }) => {
  const [initial, setInitial] = useState<LinkTarget | null>(null)
  const [introducing, setIntroducing] = useState<LinkedPeer | null>(null)
  const [proxying, setProxying] = useState<LinkedPeer | null>(null)
  const [dismissed, setDismissed] = useState<string[]>([])
  const suggestions = scraperSuggestions(peers).filter(item => !dismissed.includes(item.address))
  const [showUnlinked, setShowUnlinked] = useState(false)
  const [renaming, setRenaming] = useState<LinkedPeer | null>(null)
  const [error, setError] = useState<unknown>(null)
  const unlinkedCount = peers.filter(p => p.revoked).length
  const rows = useMemo(() => [...peers].filter(p => showUnlinked || !p.revoked).sort(byStatus), [peers, showUnlinked])

  const unlink = useWsMutation('peer.unlink', {
    toPayload: (peer: LinkedPeer) => ({ peer: String(peer.id) }),
    invalidates: [...PEER_READS],
    onSuccess: data => notify.success(PEERS_COPY.unlinked(peerLabel(data.peer)), PEERS_COPY.unlinkedHint),
  })

  const askUnlink = async (peer: LinkedPeer) => {
    const name = peerLabel(peer)
    const ok = await confirm({
      title: PEERS_COPY.unlinkTitle(name),
      description: PEERS_COPY.unlinkBody(name),
      confirmLabel: PEERS_COPY.unlinkConfirm,
      tone: 'danger',
    })
    if (!ok) return
    setError(null)
    unlink.mutate(peer, { onError: setError })
  }

  const columns: Column<LinkedPeer>[] = [
    { key: 'name', header: 'Server', className: 'w-full', sortValue: p => p.name.toLowerCase(), cell: p => <Summary peer={p} /> },
    {
      key: 'linked',
      header: 'Linked',
      sortValue: p => p.linked_at,
      cell: p => (
        <span className="whitespace-nowrap tabular text-fg-muted" title={formatDateTime(p.linked_at)}>
          {formatRelative(p.linked_at)}
        </span>
      ),
      hideBelow: 'md',
    },
  ]

  return (
    <>
      <PeerError error={error} fallback={PEERS_COPY.unlinkFailed} className="mb-3" />
      {suggestions.slice(0, 3).map(({ via, address }) => (
        <section key={address} className="mb-4 space-y-2 rounded-card border border-line bg-surface-1 p-4 text-sm">
          <h3 className="font-semibold">Reduce duplicate price scraping?</h3>
          <p className="break-words">
            This server trusts <strong>{peerLabel(via)}</strong>, which reports a link to <code>{address}</code>.
            Both ends run price scrapers. An API-only link could let one pause if the other supplies trusted prices for all its providers.
          </p>
          <p className="text-fg-muted">Verify the address with the other operator and compare pairing codes. An API-only pair can use the other server’s own signed prices. A recommendation alone grants no trust.</p>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="primary" onClick={() => setInitial({ address })}>Review low-trust link</Button>
            <Button size="sm" variant="ghost" onClick={() => setDismissed(prev => [...prev, address])}>Dismiss</Button>
          </div>
        </section>
      ))}
      <DataTable
        rows={rows}
        columns={columns}
        rowKey={p => p.id}
        rowLabel={peerLabel}
        detail={p => (
          <Detail peer={p}>
            {p.api_only ? (
              <Button size="sm" onClick={() => setInitial({ upgrade: p, address: p.endpoints[0] ? hostPort(p.endpoints[0]) : '' })}>
                Upgrade to full trust
              </Button>
            ) : (
              <Button size="sm" onClick={() => setProxying(p)}>
                {proxyLabel(p.proxy_mirror)}
              </Button>
            )}
            <Button size="sm" onClick={() => setIntroducing(p)}>
              {p.introduction_address || p.price_pair_permissions ? 'Price introductions on' : 'Price introductions'}
            </Button>
          </Detail>
        )}
        empty={empty}
        filter={(p, q) => [p.name, p.node_id, p.spki_sha256, peerVersion(p) ?? ''].some(v => v.toLowerCase().includes(q))}
        filterPlaceholder={PEERS_COPY.filter}
        toolbar={
          unlinkedCount ? (
            <span className="flex items-center gap-2">
              <Checkbox id="peers-show-unlinked" checked={showUnlinked} onCheckedChange={setShowUnlinked} data-testid="peers-show-unlinked" />
              <Label htmlFor="peers-show-unlinked" className="text-fg-muted">
                {PEERS_COPY.showUnlinked(unlinkedCount)}
              </Label>
            </span>
          ) : null
        }
        rowActions={p =>
          p.revoked ? null : (
            <span className="inline-flex items-center gap-0.5">
              <IconButton label={`Rename ${peerLabel(p)}`} icon={PenIcon} size="icon-sm" onClick={() => setRenaming(p)} data-testid={`peer-rename-${p.id}`} />
              <IconButton
                label={`Unlink ${peerLabel(p)}`}
                icon={BanIcon}
                size="icon-sm"
                className="hover:text-danger"
                disabled={unlink.isPending && unlink.variables?.id === p.id}
                onClick={() => void askUnlink(p)}
                data-testid={`peer-unlink-${p.id}`}
              />
            </span>
          )
        }
      />
      {initial && <LinkDialog open initial={initial} onOpenChange={open => !open && setInitial(null)} />}
      {introducing && <IntroductionDialog peer={introducing} close={() => setIntroducing(null)} />}
      {proxying && <ProxyMirrorDialog peer={proxying} close={() => setProxying(null)} />}
      {renaming ? <RenamePeerDialog peer={renaming} open onOpenChange={open => !open && setRenaming(null)} /> : null}
    </>
  )
}
