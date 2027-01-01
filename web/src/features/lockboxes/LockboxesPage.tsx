'use client'

import React, { useEffect, useMemo, useState } from 'react'
import dynamic from 'next/dynamic'
import { api } from '@/lib/session'
import { useCalled } from '@/components/shell/commandPaletteStore'
import { invalidate, useWs } from '@/lib/query'
import { useHello } from '@/lib/hello'
import { formatDateTime, formatRelative } from '@/lib/format'
import { PageHeader } from '@/components/ui/Panel'
import { Button } from '@/components/ui/Button'
import { Badge } from '@/components/ui/Badge'
import { Segmented } from '@/components/ui/Tabs'
import { DataTable, type Column } from '@/components/ui/DataTable'
import { DropdownMenu, type MenuEntry } from '@/components/ui/Menu'
import { confirm } from '@/components/ui/Confirm'
import { notify } from '@/components/ui/Toast'
import { EmptyState, ErrorState, QueryState, Loading } from '@/components/ui/State'
import { BanIcon, EllipsisIcon, LockIcon, PaperPlaneIcon, PlusIcon, TrashIcon } from '@/components/ui/icons'
import { LOCKBOX_CAPABILITY, useLockboxAccess } from '@/features/lockboxes/access'
import { draftFromTemplate, type Draft } from '@/features/lockboxes/draft'
import {
  STATE_LABEL,
  STATE_TONE,
  actionsFor,
  openerText,
  readChanged,
  stateText,
  type LockboxRow,
} from '@/features/lockboxes/model'
import { WsError } from '@/lib/ws/errors'
import type { WsModels } from '@/util/generated/wsContract'

const CreateLockboxDialog = dynamic(
  () => import('@/features/lockboxes/CreateLockboxDialog').then(m => m.CreateLockboxDialog),
  { ssr: false },
)
const OpenLockboxDialog = dynamic(
  () => import('@/features/lockboxes/OpenLockboxDialog').then(m => m.OpenLockboxDialog),
  { ssr: false },
)

type Lockbox = WsModels['Lockbox']
type Scope = 'own' | 'all'

// lockbox.changed reaches every signed-in session of the owner: refetch the list on it, and after a reconnect (pushes
// sent while the socket was down are gone).
const useLockboxPush = () =>
  useEffect(() => {
    const offMessage = api.onMessage(message => {
      if (readChanged(message)) void invalidate('lockbox.list')
    })
    const offStatus = api.subscribe(status => {
      if (status === 'open') void invalidate('lockbox.list')
    })
    return () => {
      offMessage()
      offStatus()
    }
  }, [])

export const LockboxesPage = () => {
  const access = useLockboxAccess()
  const allowed = access.use || access.manageAll
  const hello = useHello(allowed)

  if (!allowed) return <ErrorState error={new WsError('denied', 'Lockbox needs a role that allows it')} />
  if (hello.isPending)
    return (
      <Loading />
    )
  if (!hello.data?.capabilities.includes(LOCKBOX_CAPABILITY))
    return (
      <>
        <PageHeader title="Lockboxes" />
        <div className="panel">
          <EmptyState
            icon={LockIcon}
            title="Lockbox isn’t available on this server"
            description="This server doesn’t offer Lockbox yet. It arrives with a newer Vaulthalla version."
          />
        </div>
      </>
    )
  return <Lockboxes />
}

const Lockboxes = () => {
  const access = useLockboxAccess()
  const [scope, setScope] = useState<Scope>(access.use ? 'own' : 'all')
  const [creating, setCreating] = useState<{ initial?: Draft } | null>(null)
  const [opening, setOpening] = useState<{ id: string; title: string } | null>(null)
  useLockboxPush()
  useCalled(what => {
    if (what !== 'new-lockbox' || !access.use) return false
    setCreating({})
    return true
  })

  // Others' lockboxes don't push to this session: poll the all view.
  const list = useWs('lockbox.list', scope === 'all' ? { scope: 'all' } : {}, {
    refetchInterval: scope === 'all' ? 30_000 : false,
  })
  const devices = useWs('device.list', {}, { staleTime: 60_000, retry: false, enabled: access.use })
  const deviceNames = useMemo(() => new Map((devices.data?.devices ?? []).map(d => [d.id, d.name])), [devices.data])

  const sendAgain = async (row: Lockbox) => {
    try {
      const { lockbox } = await api.send('lockbox.get', { id: row.id })
      setCreating({ initial: draftFromTemplate(lockbox.template ?? '') })
    } catch (error) {
      notify.error(error, 'Could not read the request to send it again')
    }
  }

  const revoke = async (row: Lockbox) => {
    const ok = await confirm({
      title: `Cancel “${row.title}”?`,
      description:
        row.state === 'sealed' ?
          'The answer that arrived is wiped from the server without being opened. This can’t be undone.'
        : 'The link stops working right away. This can’t be undone.',
      confirmLabel: 'Cancel lockbox',
      cancelLabel: 'Keep it',
      tone: 'danger',
    })
    if (!ok) return
    try {
      await api.send('lockbox.revoke', { id: row.id })
      await invalidate('lockbox.list')
      notify.success('Lockbox cancelled')
    } catch (error) {
      notify.error(error, 'Could not cancel the lockbox')
    }
  }

  const remove = async (row: Lockbox) => {
    const ok = await confirm({
      title: `Delete “${row.title}”?`,
      description: 'It is removed from this list. Nothing else changes.',
      confirmLabel: 'Delete',
      tone: 'danger',
    })
    if (!ok) return
    try {
      await api.send('lockbox.delete', { id: row.id })
      await invalidate('lockbox.list')
      notify.success('Lockbox deleted')
    } catch (error) {
      notify.error(error, 'Could not delete the lockbox')
    }
  }

  const columns: Column<Lockbox>[] = [
    {
      key: 'title',
      header: 'Title',
      sortValue: row => row.title.toLowerCase(),
      cell: row => <span className="text-fg font-medium">{row.title}</span>,
    },
    ...(scope === 'all' ?
      [
        {
          key: 'owner',
          header: 'Owner',
          sortValue: (row: Lockbox) => row.owner_id,
          cell: (row: Lockbox) => (row.owner_id === access.userId ? 'You' : `User #${row.owner_id}`),
          hideBelow: 'md' as const,
        },
      ]
    : []),
    {
      key: 'state',
      header: 'State',
      sortValue: row => row.state,
      className: 'py-2',
      cell: row => {
        const opener = openerText(row as LockboxRow, deviceNames)
        return (
          <div className="space-y-1 py-1 sm:min-w-48">
            <Badge tone={STATE_TONE[row.state]} dot={row.state === 'sealed'}>
              {STATE_LABEL[row.state]}
            </Badge>
            <p className="text-fg-subtle max-w-sm text-xs whitespace-normal">{stateText(row, opener)}</p>
          </div>
        )
      },
    },
    {
      key: 'opener',
      header: 'Opened by',
      hideBelow: 'md',
      cell: row => <span className="text-fg-muted">{openerText(row as LockboxRow, deviceNames)}</span>,
    },
    {
      key: 'expires',
      header: 'Expires',
      hideBelow: 'sm',
      sortValue: row => row.expires_at,
      cell: row =>
        row.state === 'open' ?
          <span className="whitespace-nowrap text-fg-muted tabular" title={formatDateTime(row.expires_at)}>
            {formatRelative(row.expires_at)}
          </span>
        : row.state === 'sealed' && row.sealed_until ?
          <span className="text-fg-muted tabular" title={formatDateTime(row.sealed_until)}>
            Answer kept until {formatDateTime(row.sealed_until)}
          </span>
        : <span className="text-fg-faint">—</span>,
    },
    {
      key: 'created',
      header: 'Created',
      hideBelow: 'lg',
      sortValue: row => row.created_at,
      cell: row => <span className="text-fg-muted tabular">{formatDateTime(row.created_at)}</span>,
    },
  ]

  const rowActions = (row: Lockbox) => {
    const actions = actionsFor(row, { mine: row.owner_id === access.userId, manageAll: access.manageAll })
    const entries: MenuEntry[] = []
    if (actions.includes('send_again'))
      entries.push({ key: 'again', label: 'Send again…', icon: PaperPlaneIcon, onSelect: () => void sendAgain(row) })
    if (actions.includes('revoke'))
      entries.push({ key: 'revoke', label: 'Cancel…', icon: BanIcon, danger: true, onSelect: () => void revoke(row) })
    if (actions.includes('delete'))
      entries.push({ key: 'delete', label: 'Delete…', icon: TrashIcon, danger: true, onSelect: () => void remove(row) })
    return (
      <div className="flex items-center justify-end gap-1 whitespace-nowrap">
        {actions.includes('open') ?
          <Button size="sm" variant="primary" onClick={() => setOpening({ id: row.id, title: row.title })}>
            <LockIcon aria-hidden />
            Open
          </Button>
        : null}
        {actions.includes('send_again') ?
          <Button size="sm" variant="subtle" onClick={() => void sendAgain(row)}>
            <PaperPlaneIcon aria-hidden />
            Send again
          </Button>
        : null}
        {entries.length ?
          <DropdownMenu
            label={`Actions for ${row.title}`}
            entries={entries}
            trigger={
              <button
                type="button"
                aria-label={`Actions for ${row.title}`}
                className="text-fg-subtle hover:bg-surface-3 hover:text-fg grid size-8 shrink-0 place-items-center rounded-md">
                <EllipsisIcon className="size-4" aria-hidden />
              </button>
            }
          />
        : null}
      </div>
    )
  }

  return (
    <>
      <PageHeader
        title="Lockboxes"
        description="Ask someone for passwords or keys with a one-time link. What they send is sealed in their browser, and only you can open it."
        actions={
          <>
            {access.manageAll && access.use ?
              <Segmented
                label="Whose lockboxes"
                value={scope}
                onChange={setScope}
                options={[
                  { value: 'own', label: 'Mine' },
                  { value: 'all', label: 'Everyone’s' },
                ]}
              />
            : null}
            {access.use ?
              <Button variant="primary" onClick={() => setCreating({})}>
                <PlusIcon aria-hidden />
                New lockbox
              </Button>
            : null}
          </>
        }
      />
      <QueryState query={list}>
        {data =>
          data.lockboxes.length ?
            <DataTable
              rows={data.lockboxes}
              columns={columns}
              rowKey={row => row.id}
              rowActions={rowActions}
              initialSort={{ key: 'created', dir: 'desc' }}
              filter={(row, q) => row.title.toLowerCase().includes(q)}
              filterPlaceholder="Filter by title…"
            />
          : <div className="panel" data-testid="lockboxes-empty">
              <EmptyState
                icon={LockIcon}
                title={scope === 'all' ? 'Nobody has a lockbox yet' : 'No lockboxes yet'}
                description="A lockbox asks someone outside Vaulthalla for credentials. They fill in a form behind a one-time link, and the answer stays sealed until you open it."
                action={
                  access.use ?
                    <Button variant="primary" onClick={() => setCreating({})}>
                      <PlusIcon aria-hidden />
                      New lockbox
                    </Button>
                  : undefined
                }
              />
            </div>
        }
      </QueryState>
      {creating ?
        <CreateLockboxDialog initial={creating.initial} onClose={() => setCreating(null)} />
      : null}
      {opening ?
        <OpenLockboxDialog lockboxId={opening.id} title={opening.title} onClose={() => setOpening(null)} />
      : null}
    </>
  )
}
