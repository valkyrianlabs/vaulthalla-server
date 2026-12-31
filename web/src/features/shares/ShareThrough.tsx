'use client'

import React, { useState } from 'react'
import dynamic from 'next/dynamic'
import Link from 'next/link'
import { useWs } from '@/lib/query'
import { useCan } from '@/lib/permissions'
import { cn } from '@/util/cn'
import { Field, Select } from '@/components/ui/Field'
import { CircleCheckIcon, TriangleExclamationIcon } from '@/components/ui/icons'
import { groupsOf, isChoice, isLocalHost, startsAt, type Group, type Place, type Standing, type ThroughServer } from '@/features/shares/linkAddress'

// Only where there is something to say.
const RoomCheck = dynamic(() => import('@/features/shares/ThroughNotes').then(m => m.RoomCheck), { ssr: false })
const Fixes = dynamic(() => import('@/features/shares/ThroughNotes').then(m => m.Fixes), { ssr: false })

const LAST = 'vh.share.through'

export interface ThroughChoice {
  place: Place
  groups: Group[]
  servers: ThroughServer[]
  current?: Standing
  // It is somewhere else than it was, so the link that is out stops working.
  moved: boolean
  choose: (key: string) => void
  // For the next link.
  remember: () => void
}

const isFixable = (s: ThroughServer) => s.fix === 'allow' && s.peer !== null

const HERE: Place = { node_id: null, address: null }

// `current`: where the link opens now, for one that is changed. New ones start with what was chosen last.
export const useShareThrough = ({ vaultId, current }: { vaultId: number; current?: Standing }): ThroughChoice => {
  const servers = useWs('share.through.options', { vault_id: vaultId }, { staleTime: 15_000 }).data?.servers ?? []
  const [chosen, setChosen] = useState<string | null>(null)
  const groups = groupsOf(servers, window.location.host, current)
  const entries = groups.flatMap(g => g.entries)
  const now = current && entries.find(e => e.node_id === current.node_id && e.address === current.address)
  const { node_id, address } = entries.find(e => e.key === chosen) ?? now ?? startsAt(groups, localStorage.getItem(LAST)) ?? HERE
  const place = { node_id, address }
  return {
    place,
    groups,
    servers,
    current,
    moved: Boolean(current && servers.length && (current.node_id !== node_id || current.address !== address)),
    choose: setChosen,
    remember: () => localStorage.setItem(LAST, `${node_id ?? ''} ${address ?? ''}`),
  }
}

// Where the link opens, and whether it does. `sent`: the link is out, so moving it takes it away from whoever has it. `uploads`:
// people put files in with it. `bytes`: what one download of it takes, where that is known.
export const ShareThrough = ({ id, at, uploads, sent = true, bytes }: { id: string; at: ThroughChoice; uploads?: boolean; sent?: boolean; bytes?: number | null }) => {
  const { place, groups, current } = at
  const stays = current && !at.moved
  return (
    <Field
      label="Share through"
      htmlFor={isChoice(groups) ? id : undefined}
      hint={
        !place.node_id ? undefined
        : uploads ? 'The files come to this server as they are sent, so it has to be on. The other one passes them on and keeps nothing, but whoever runs it could read them.'
        : 'The files come from this server while they are downloaded, so it has to be on. The other one passes them on and keeps nothing, but whoever runs it could read them.'
      }>
      {isChoice(groups) ? (
        <Select id={id} value={`${place.node_id ?? ''} ${place.address ?? ''}`} onChange={e => at.choose(e.target.value)}>
          {groups.map(g => (
            <optgroup key={g.node_id ?? ''} label={g.label}>
              {g.entries.map(e => (
                <option key={e.key} value={e.key} disabled={e.disabled}>
                  {e.label}
                </option>
              ))}
            </optgroup>
          ))}
        </Select>
      ) : (
        <p className="text-sm text-fg">{groups[0]?.entries[0]?.label ?? window.location.host}</p>
      )}
      {at.moved && sent ? (
        <p role="status" className="flex items-start gap-1.5 text-xs text-warn">
          <TriangleExclamationIcon className="mt-0.5 size-3 shrink-0" aria-hidden />
          <span>It gets a new link, which you send again. The one people have now stops working as soon as you save.</span>
        </p>
      ) : null}
      {stays && current.problem ? (
        <p role="status" className="flex items-start gap-1.5 text-xs text-warn">
          <TriangleExclamationIcon className="mt-0.5 size-3 shrink-0" aria-hidden />
          <span>{current.message}</span>
        </p>
      ) : (
        <AddressCheck place={place} />
      )}
      {place.node_id && bytes ? <RoomCheck node={place.node_id} server={at.servers.find(s => s.node_id === place.node_id)?.name ?? 'That server'} bytes={bytes} /> : null}
      {at.servers.some(isFixable) ? <Fixes servers={at.servers.filter(isFixable)} /> : null}
    </Field>
  )
}

const GOOD = new Set(['opens'])
const UNSURE = new Set(['opens_inside', 'no_answer'])

// Whether links open at their address, asked by the server itself. Said before a link is copied.
export const AddressCheck = ({ place, className }: { place: Place; className?: string }) => {
  const check = useWs('share.address.check', place, { staleTime: 25_000, retry: false })
  const again = (
    <button type="button" className="text-accent-text hover:underline disabled:opacity-60" disabled={check.isFetching} onClick={() => void check.refetch()}>
      {check.isFetching ? 'Checking…' : 'Check again'}
    </button>
  )
  if (check.isPending)
    return (
      <p role="status" className={cn('text-xs text-fg-subtle', className)}>
        Checking that links open there…
      </p>
    )
  // An older or busy server: the link is as good as it was, and nothing is claimed about it.
  if (check.isError) return null
  const { state, message } = check.data
  if (state === 'no_address') return <NoAddress className={className} />
  const Icon = GOOD.has(state) ? CircleCheckIcon : TriangleExclamationIcon
  return (
    <p role="status" data-state={state} className={cn('flex items-start gap-1.5 text-xs', GOOD.has(state) ? 'text-ok' : UNSURE.has(state) ? 'text-fg-muted' : 'text-warn', className)}>
      <Icon className="mt-0.5 size-3 shrink-0" aria-hidden />
      <span>
        {message} {GOOD.has(state) ? null : again}
      </span>
    </p>
  )
}

const NoAddress = ({ className }: { className?: string }) => {
  const admin = useCan({ superAdmin: true })
  const local = isLocalHost(window.location.host)
  return (
    <p role="status" data-state="no_address" className={cn('flex items-start gap-1.5 text-xs text-warn', className)}>
      <TriangleExclamationIcon className="mt-0.5 size-3 shrink-0" aria-hidden />
      <span>
        {local ?
          'This server has no public address yet, so the link only works for people in your network.'
        : `This server has no public address set, so the link has the one you use now. It works for whoever can reach ${window.location.host}.`}{' '}
        {admin ? (
          <Link href="/settings/network#public_addresses" className="text-accent-text hover:underline">
            Add a public address
          </Link>
        ) : (
          'An admin can add one under Settings, Sharing.'
        )}
      </span>
    </p>
  )
}
