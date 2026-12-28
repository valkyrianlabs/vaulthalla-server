'use client'

import React, { useState } from 'react'
import { useWs, invalidate } from '@/lib/query'
import { api } from '@/lib/session'
import { cn } from '@/util/cn'
import { Button } from '@/components/ui/Button'
import { Checkbox } from '@/components/ui/Choice'
import { Field, Input, Select } from '@/components/ui/Field'
import { InlineError } from '@/components/ui/State'
import { DownloadIcon, EyeIcon, UploadIcon } from '@/components/ui/icons'
import type { ShareLink } from '@/models/linkShare'
import { useSharingPolicy } from '@/features/shares/policy'
import { DEFAULT_LINK_DAYS, defaultLinkEnd, localDateTime } from '@/features/shares/expiry'
import { PRESETS, presetOf, presetOperations, presetText, whatTheySee, type SharePreset } from '@/features/shares/shareMeta'
import { ShareThrough, useShareThrough } from '@/features/shares/ShareThrough'
import { addressOf, type Place } from '@/features/shares/linkAddress'
import { ANYONE, WhoCanOpen, isComplete, type Audience } from '@/features/shares/WhoCanOpen'

const PRESET_ICONS = { access: EyeIcon, download: DownloadIcon, upload: UploadIcon }

export interface LinkTarget {
  id: number
  name: string
  path: string
  isDirectory: boolean
}

export interface MadeLink {
  url: string
  sees: string
  place: Place
  warnings: string[]
}

const audienceOf = (link: ShareLink): Audience => ({
  named: link.access_mode === 'email_validated',
  emails: (link.recipients ?? []).flatMap(r => (r.email ? [r.email] : [])),
})

const sameList = (a: string[], b: string[]) => a.length === b.length && a.every(x => b.includes(x))

// Everything a link can be, in one form: a new one for `target`, or `link` changed. What wasn't touched isn't sent.
export const LinkForm = ({
  vaultId,
  target,
  link,
  onMade,
  onChanged,
  onCancel,
  children,
}: {
  vaultId: number
  target: LinkTarget
  link?: ShareLink
  onMade?: (made: MadeLink) => void
  // `made`: it moved to another address, so there is a new link to send.
  onChanged?: (made?: MadeLink) => void
  onCancel: () => void
  children?: React.ReactNode
}) => {
  const { isDirectory } = target
  const before = link ? audienceOf(link) : null
  // People whose address the server never kept: they stay on the list unless it is changed.
  const unnamed = (link?.recipients ?? []).filter(r => !r.email).length
  // A linked server hands out downloads and nothing else, so that is what a new link there starts as.
  const [chosenPreset, setPreset] = useState<SharePreset | null>(link ? presetOf(link) : null)
  const at = useShareThrough({ vaultId, current: link?.through, ownOnly: chosenPreset !== null && chosenPreset !== 'download' })
  const preset = chosenPreset ?? (isDirectory && !at.place.node_id ? 'access' : 'download')
  // Named people from the start where this server makes no other links.
  const { modes } = useSharingPolicy()
  const [chosen, setAudience] = useState<Audience | null>(before)
  const audience = chosen ?? (modes.length && !modes.includes('public') ? { ...ANYONE, named: true } : ANYONE)
  const [label, setLabel] = useState(link?.public_label || target.name || 'Shared files')
  const [expires, setExpires] = useState(() => (link ? (link.expires_at ? localDateTime(new Date(link.expires_at)) : '') : defaultLinkEnd(new Date())))
  const [downloads, setDownloads] = useState(link?.max_downloads ? String(link.max_downloads) : '')
  const [tellMe, setTellMe] = useState(link?.notify ?? true)
  const [chosenRole, setChosenRole] = useState<number | null>(null)
  const [busy, setBusy] = useState(false)
  const [tried, setTried] = useState(false)
  const [error, setError] = useState<unknown>(null)

  const templates = useWs('roles.vault.list', null, { staleTime: 5 * 60_000 }).data?.roles ?? []
  const roleNow = link ? (link.vault_role_id ?? link.recipients?.[0]?.vault_role_id ?? null) : null
  const presetChanged = Boolean(link) && preset !== presetOf(link!)
  const role =
    chosenRole ??
    (link && !presetChanged ? roleNow : null) ??
    templates.find(r => r.name === PRESETS[preset].role)?.id ??
    templates.find(r => r.name === 'implicit_deny')?.id ??
    null
  const roleChanged = !link || role !== roleNow
  const listChanged = !before || !sameList(audience.emails, before.emails)
  const keepsUnnamed = audience.named && unnamed > 0 && !listChanged
  const missing =
    !audience.named ? null
    : keepsUnnamed && roleChanged ? 'Add the addresses again: they weren’t kept with this older link, and what people can do changes with it.'
    : !keepsUnnamed && !isComplete(audience) ? 'Add at least one address.'
    : null

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    setTried(true)
    if (missing) return
    if (!role) return setError(new Error('No share role template is available. Check Roles → Vault.'))
    setBusy(true)
    setError(null)
    const sees = whatTheySee({ preset, named: audience.named, isDirectory })
    const everyone = { public_role_assignment: { vault_role_id: role } }
    const people = { recipient_role_assignments: audience.named ? audience.emails.map(email => ({ email, role_assignment: { vault_role_id: role } })) : [] }
    const what = { link_type: PRESETS[preset].linkType, allowed_ops: presetOperations(preset, isDirectory) }
    const rules = {
      access_mode: audience.named ? ('email_validated' as const) : ('public' as const),
      name: label,
      public_label: label,
      expires_at: expires ? new Date(expires).toISOString() : null,
      max_downloads: preset !== 'upload' && downloads ? Number(downloads) : null,
      notify: tellMe,
    }
    try {
      if (link) {
        const changed = await api.send('share.link.update', {
          id: link.id,
          ...rules,
          ...(presetChanged ? what : {}),
          ...(roleChanged ? everyone : {}),
          ...((roleChanged || listChanged) && !keepsUnnamed ? people : {}),
          ...(at.moved ? { through: at.place } : {}),
        })
        await invalidate('share.link.list')
        const { origin, url_path } = changed
        onChanged?.(url_path ? { url: addressOf({ origin, url_path }), place: at.place, sees, warnings: [] } : undefined)
        return
      }
      const res = await api.send('share.link.create', {
        vault_id: vaultId,
        root_entry_id: target.id,
        root_path: target.path,
        target_type: isDirectory ? 'directory' : 'file',
        ...rules,
        ...what,
        duplicate_policy: 'reject',
        through: at.place,
        ...everyone,
        ...people,
      })
      at.remember()
      await invalidate('share.link.list')
      onMade?.({ url: addressOf(res), place: at.place, sees, warnings: res.warnings ?? [] })
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={submit} className="space-y-5">
      {children}
      <fieldset>
        <legend className="mb-2 text-[13px] font-medium text-fg-muted">What do they get?</legend>
        <div className={cn('grid gap-2', isDirectory ? 'sm:grid-cols-3' : 'sm:grid-cols-2')} role="radiogroup" aria-label="What do they get?">
          {(Object.keys(PRESETS) as SharePreset[])
            .filter(p => isDirectory || !PRESETS[p].dirOnly)
            .map(p => {
              const Icon = PRESET_ICONS[p]
              const active = preset === p
              const { title, description } = presetText(p, isDirectory)
              return (
                <button
                  key={p}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  onClick={() => {
                    setPreset(p)
                    setChosenRole(null)
                  }}
                  className={cn(
                    'flex flex-col items-start gap-1.5 rounded-card border border-line bg-surface-1 p-3 text-left transition-colors hover:border-line-strong',
                    active && 'border-accent-line bg-accent-soft hover:border-accent-line',
                  )}>
                  <Icon className={cn('size-4 text-fg-subtle', active && 'text-accent-text')} aria-hidden />
                  <span className="text-sm font-medium text-fg">{title}</span>
                  <span className="text-xs leading-snug text-fg-subtle">{description}</span>
                </button>
              )
            })}
        </div>
      </fieldset>

      <WhoCanOpen
        value={audience}
        onChange={setAudience}
        error={tried ? missing : null}
        note={
          keepsUnnamed ? (
            <p className="text-xs text-fg-subtle">
              {unnamed === 1 ? 'One person' : `${unnamed} people`} on this older link can open it too. Their addresses weren’t kept, so changing this list takes them off it.
            </p>
          ) : undefined
        }
      />

      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Stops working" htmlFor="share-expires" hint={expires ? 'You can end or extend it any time.' : 'Never. It works until you revoke it.'}>
          <div className="flex gap-2">
            <Input id="share-expires" type="datetime-local" className="min-w-0" value={expires} onChange={e => setExpires(e.target.value)} />
            <Button onClick={() => setExpires(expires ? '' : defaultLinkEnd(new Date()))}>{expires ? 'Never' : `${DEFAULT_LINK_DAYS} days`}</Button>
          </div>
        </Field>
        {preset === 'upload' ? null : (
          <Field label="Number of downloads" htmlFor="share-downloads" hint={downloads ? 'After that the link gives nothing more.' : 'Empty: no limit.'}>
            <Input id="share-downloads" type="number" min={1} max={1_000_000} step={1} inputMode="numeric" placeholder="No limit" value={downloads} onChange={e => setDownloads(e.target.value)} />
          </Field>
        )}
      </div>

      <ShareThrough id="share-through" at={at} only={preset === 'download' ? undefined : `A linked server can only hand out “${PRESETS.download.title}”, so this link opens at this server.`} />

      {preset === 'upload' ? null : (
        <label className="flex cursor-pointer items-center gap-2 text-[13px] text-fg-muted">
          <Checkbox checked={tellMe} onCheckedChange={setTellMe} /> Tell me when it was downloaded, or when a download stops halfway
        </label>
      )}

      <details className="group rounded-card border border-line bg-surface-1 px-3 py-2">
        <summary className="cursor-pointer text-[13px] text-fg-muted select-none">More options</summary>
        <div className="mt-3 grid gap-4 pb-1 sm:grid-cols-2">
          <Field label="Name on the page" htmlFor="share-label" hint="What people see it called. Also in your list of links.">
            <Input id="share-label" value={label} maxLength={255} onChange={e => setLabel(e.target.value)} required />
          </Field>
          <Field label="Role" htmlFor="share-role" hint="Fits what you chose above. Another one can allow less.">
            <Select id="share-role" value={role ?? ''} onChange={e => setChosenRole(Number(e.target.value) || null)}>
              {templates.map(r => (
                <option key={r.id} value={r.id}>
                  {r.name.replace(/_/g, ' ')}
                </option>
              ))}
            </Select>
          </Field>
        </div>
      </details>

      <p className="rounded-card border border-line bg-surface-1 px-3 py-2.5 text-[13px] text-fg-muted" data-testid="share-what-they-see">
        <span className="text-fg-subtle">When somebody opens it: </span>
        {whatTheySee({ preset, named: audience.named, isDirectory })}
      </p>

      <InlineError error={error} />
      <div className="flex justify-end gap-2">
        <Button variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" loading={busy}>
          {link ? 'Save changes' : 'Create link'}
        </Button>
      </div>
    </form>
  )
}
