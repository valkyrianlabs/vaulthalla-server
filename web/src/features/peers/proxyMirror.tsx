'use client'

import React from 'react'
import Link from 'next/link'
import { useWs, useWsMutation } from '@/lib/query'
import type { Command } from '@/lib/ws/client'
import { Button } from '@/components/ui/Button'
import { SwitchRow } from '@/components/ui/Choice'
import { THROUGH_SERVER } from '@/features/packages/name'
import { hostOf } from '@/features/shares/linkAddress'
import { peerLabel, type LinkedPeer } from './model'
import { PeerError } from './parts'

export const PROXY = {
  name: 'Proxy Mirror',
  // Every read it changes.
  reads: ['peer.list', 'share.through.options', 'share.link.list', 'package.list', 'package.get'] satisfies Command[] as Command[],
}

export interface Choice {
  // That server may hand out this one's links.
  allow: boolean
  // This server hands out that one's.
  serve: boolean
}

// This server's public addresses; undefined until they are known.
export const useOwnAddresses = () => useWs('share.through.options', {}, { staleTime: 15_000 }).data?.servers.find(s => s.node_id === null)?.addresses

const NoAddress = () => (
  <>
    This server has no public address yet.{' '}
    <Link href="/settings/network#public_addresses" className="text-accent-text hover:underline">
      Add one first
    </Link>
  </>
)

// The two directions, in words. Both servers have to say yes to each.
export const ProxySwitches = ({
  name,
  value,
  onChange,
  own,
  allowNow,
  serveNow,
  disabled,
}: {
  name: string
  value: Choice
  onChange: (value: Choice) => void
  own?: string[]
  allowNow?: string | null
  serveNow?: string | null
  disabled?: boolean
}) => (
  <div className="space-y-3">
    <SwitchRow
      id="proxy-allow"
      label={`${name} may hand out this server’s links`}
      hint={
        <>
          Only those that whoever shares gives to it, which takes the permission “{THROUGH_SERVER}”. Whoever runs {name} could read what passes, and put files where an upload link allows it.
          {allowNow ? <span className="mt-1 block text-fg-muted">{allowNow}</span> : null}
        </>
      }
      checked={value.allow}
      onCheckedChange={allow => onChange({ ...value, allow })}
      disabled={disabled}
    />
    <SwitchRow
      id="proxy-serve"
      label={`This server hands out ${name}’s links`}
      hint={
        <>
          {own?.length ? `At ${own.map(hostOf).join(' and ')}, while ${name} is connected. The traffic passes through here.` : <NoAddress />}
          {serveNow ? <span className="mt-1 block text-fg-muted">{serveNow}</span> : null}
        </>
      }
      checked={value.serve}
      onCheckedChange={serve => onChange({ ...value, serve })}
      disabled={disabled || (!own?.length && !value.serve)}
    />
  </div>
)

// What is ticked while linking: the rest stays unanswered.
export const chosenOf = ({ allow, serve }: Choice) => ({ ...(allow ? { allow } : {}), ...(serve ? { serve } : {}) })

export const ProxyWhileLinking = ({ name = 'The other server', ...rest }: { name?: string; value: Choice; onChange: (value: Choice) => void; own?: string[]; disabled?: boolean }) => (
  <details className="group rounded-card border border-line px-3 py-2">
    <summary className="cursor-pointer text-[13px] text-fg-muted select-none">{PROXY.name}: let one of them hand out the other’s links</summary>
    <div className="mt-3 pb-1">
      <ProxySwitches name={name} {...rest} />
      <p className="mt-2 text-xs text-fg-subtle">The other server has to agree. You can also change it later.</p>
    </div>
  </details>
)

// Linked servers whose admin switched it on at their end and waits for the answer of this one.
export const ProxyRequests = ({ peers }: { peers: LinkedPeer[] }) => {
  const own = useOwnAddresses()
  const answer = useWsMutation('peer.proxy.set', {
    toPayload: ({ peer, ask, yes }: { peer: number; ask: 'serve' | 'allow'; yes: boolean }) => ({ peer: String(peer), [ask]: yes }),
    invalidates: PROXY.reads,
  })
  const asked = peers.filter(p => !p.revoked).flatMap(p => (p.proxy_mirror?.asks ?? []).map(ask => ({ peer: p, ask })))
  return asked.map(({ peer, ask }) => {
    const name = peerLabel(peer)
    const pending = answer.isPending && answer.variables.peer === peer.id && answer.variables.ask === ask
    return (
      <section key={`${peer.id} ${ask}`} data-testid={`proxy-asks-${ask}`} className="mb-4 rounded-card border border-accent-line bg-accent-soft p-4 text-sm">
        <h2 className="font-semibold text-fg">{ask === 'allow' ? `${name} offers to hand out this server’s links` : `${name} asks this server to hand out its links`}</h2>
        <p className="mt-1 max-w-prose text-fg-muted">
          {ask === 'allow' ?
            <>
              Links and gifts you give to it open at {peer.proxy_mirror?.addresses.map(hostOf).join(' or ') || 'its public address'}, also for people who can’t reach this server. The files stay here and pass through it. Whoever runs {name} could read
              what passes, and nothing else.
            </>
          : own?.length ?
            <>
              Links and gifts from {name} would open at {own.map(hostOf).join(' or ')}. The files pass through this server, which keeps nothing of them, so it takes part of its bandwidth.
            </>
          : <NoAddress />}
        </p>
        <PeerError error={pending || answer.variables?.peer !== peer.id || answer.variables?.ask !== ask ? null : answer.error} fallback="Could not answer" className="mt-3" />
        <div className="mt-3 flex gap-2">
          <Button size="sm" variant="primary" loading={pending && answer.variables.yes} disabled={ask === 'serve' && !own?.length} onClick={() => answer.mutate({ peer: peer.id, ask, yes: true })}>
            Allow
          </Button>
          <Button size="sm" variant="ghost" disabled={pending} onClick={() => answer.mutate({ peer: peer.id, ask, yes: false })}>
            Not now
          </Button>
        </div>
      </section>
    )
  })
}
