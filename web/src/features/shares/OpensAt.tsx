'use client'

import React, { useState } from 'react'
import Link from 'next/link'
import { useWs } from '@/lib/query'
import { useCan } from '@/lib/permissions'
import { cn } from '@/util/cn'
import { Field, Select } from '@/components/ui/Field'
import { CircleCheckIcon, TriangleExclamationIcon } from '@/components/ui/icons'
import { THROUGH_SERVER } from '@/features/packages/name'
import { hostOf, isLocalHost, serversFor, startsAt, type LinkServer } from '@/features/shares/linkAddress'

const LAST_SERVER = 'vh.package.via'

export const useLinkOptions = () => useWs('package.options', {}, { staleTime: 60_000 })

export interface OpensAtChoice {
  // The linked server's node id; '' is this one.
  via: string
  servers: LinkServer[]
  // It has this one now, and may not any more.
  deniedId?: string
  choose: (via: string) => void
  // For the next link.
  remember: () => void
}

// `current`: what the link has now, for one that is changed. New ones start with what was chosen last.
export const useOpensAt = ({ vaultId, current, denied, linksOnly }: { vaultId: number; current?: LinkServer | null; denied?: boolean; linksOnly?: boolean }): OpensAtChoice => {
  const options = useLinkOptions().data
  const isNew = current === undefined
  const servers = serversFor(options, vaultId, current).filter(s => !linksOnly || s.share_links !== false || s.node_id === current?.node_id)
  const [chosen, setChosen] = useState<string | null>(isNew ? null : (current?.node_id ?? ''))
  const wanted = chosen ?? startsAt(options, servers, localStorage.getItem(LAST_SERVER))
  const via = servers.some(s => s.node_id === wanted) ? wanted : ''
  return {
    via,
    servers,
    deniedId: denied ? current?.node_id : undefined,
    choose: setChosen,
    remember: () => localStorage.setItem(LAST_SERVER, via),
  }
}

// Where the link opens, and whether it does. `only`: this kind of link can't be given to a linked server.
export const OpensAt = ({ id, at, only }: { id: string; at: OpensAtChoice; only?: string }) => {
  const origin = useLinkOptions().data?.origin
  const here = origin ? hostOf(origin) : window.location.host
  const via = only ? '' : at.via
  const denied = Boolean(via && via === at.deniedId)
  return (
    <Field
      label="Link opens at"
      htmlFor={at.servers.length && !only ? id : undefined}
      hint={
        denied ? `You may not send files of this vault that way any more. Choose this server, or ask an admin for the permission “${THROUGH_SERVER}”.`
        : via ? 'The files are sent from here while they are downloaded, so this server has to be on. The other one passes them on and keeps nothing, but whoever runs it could read them.'
        : only && at.servers.length ? only
        : undefined
      }>
      {at.servers.length && !only ? (
        <Select id={id} value={via} onChange={e => at.choose(e.target.value)}>
          <option value="">This server ({here})</option>
          {at.servers.map(s => (
            <option key={s.node_id} value={s.node_id}>
              {s.name} ({s.node_id === at.deniedId ? 'not allowed any more' : s.url ? hostOf(s.url) : 'not available at the moment'})
            </option>
          ))}
        </Select>
      ) : (
        <p className="text-sm text-fg">{here}</p>
      )}
      {denied ? null : <AddressCheck via={via} />}
    </Field>
  )
}

const GOOD = new Set(['opens'])
const UNSURE = new Set(['opens_inside', 'no_answer'])

// Whether links open at their address, asked by the server itself. Said before a link is copied.
export const AddressCheck = ({ via, className }: { via: string; className?: string }) => {
  const check = useWs('share.address.check', { via: via || null }, { staleTime: 25_000, retry: false })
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
          <Link href="/settings#sharing" className="text-accent-text hover:underline">
            Set the public address
          </Link>
        ) : (
          'An admin can set one under Settings, Sharing.'
        )}
      </span>
    </p>
  )
}
