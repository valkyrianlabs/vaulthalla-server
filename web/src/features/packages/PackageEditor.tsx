'use client'

import React, { useMemo, useState } from 'react'
import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { formatDate } from '@/lib/format'
import { useSession } from '@/lib/session'
import { Button } from '@/components/ui/Button'
import { SwitchRow } from '@/components/ui/Choice'
import { Field, Input, Select, Textarea } from '@/components/ui/Field'
import { InlineError } from '@/components/ui/State'
import { confirm } from '@/components/ui/Confirm'
import { ArrowLeftIcon, ChevronRightIcon, GiftIcon } from '@/components/ui/icons'
import { authSource } from '@/features/files/source'
import { ContentsPanel } from '@/features/packages/Contents'
import { CopyUrl } from '@/features/packages/CopyUrl'
import { NAME, THROUGH_SERVER } from '@/features/packages/name'
import type { PackageInfo, Server } from '@/features/packages/model'
import { countFiles, groupTotals, groupsOf, totals, type Selection } from '@/features/packages/selection'
import { RecipientCard, RecipientFrame } from '@/features/packages/RecipientView'
import { VaultTree } from '@/features/packages/VaultTree'
import { savePackage, searchVault, usePackageOptions } from '@/features/packages/api'

const DAY = 86_400_000
const LIFETIMES = [
  { value: '7', label: '7 days' },
  { value: '30', label: '30 days' },
  { value: '90', label: '90 days' },
  { value: 'date', label: 'A date I pick' },
  { value: '', label: 'Until I end it' },
]
const KEEP = 'keep'

export const untilOf = (lifetime: string, date: string, current: string | null) =>
  lifetime === KEEP ? current
  : lifetime === 'date' ? (date ? new Date(`${date}T23:59:59`).toISOString() : null)
  : lifetime ? new Date(Date.now() + Number(lifetime) * DAY).toISOString()
  : null

const addresses = (text: string) => [...new Set(text.split(/[\s,;]+/).map(a => a.trim().toLowerCase()).filter(Boolean))]

type Step = 'pick' | 'wrap'

// Today where the reader is, as a date field writes it.
const today = () => {
  const now = new Date()
  return new Date(now.getTime() - now.getTimezoneOffset() * 60_000).toISOString().slice(0, 10)
}

const isOver = (until: string | null) => Boolean(until && Date.parse(until) <= Date.now())

const NOTHING: Selection = []

const LAST_SERVER = 'vh.package.via'

// Those that hand out packages now, and the one it has when that one doesn't.
const serversFor = (now: Server[], current?: Server | null) => (current && !now.some(s => s.node_id === current.node_id) ? [...now, current] : now)

const hostOf = (url: string) => new URL(url).host

export const PackageEditor = ({
  vaults,
  pack,
  start = NOTHING,
  startVault,
  startPath,
  startStep = 'pick',
  added = 0,
}: {
  vaults: { id: number; name: string }[]
  pack?: PackageInfo
  // Files that lie in what was picked and aren't in the package.
  added?: number
  start?: Selection
  startVault?: number
  startPath?: string
  startStep?: Step
}) => {
  const router = useRouter()
  const me = useSession(s => s.user?.name ?? '')
  const options = usePackageOptions().data
  const email = options?.email
  const [step, setStep] = useState<Step>(startStep)
  const [vaultId, setVaultId] = useState(pack?.vaultId ?? vaults.find(v => v.id === startVault)?.id ?? vaults[0]?.id)
  const vault = vaults.find(v => v.id === vaultId) ?? vaults[0]
  const source = useMemo(() => authSource(vault), [vault])
  const [selection, setSelection] = useState<Selection>(start)
  const [form, setForm] = useState({
    name: pack?.name ?? '',
    recipient: pack?.recipient ?? '',
    sender: pack?.sender ?? me,
    message: pack?.message ?? '',
    // A draft can lie longer than it was meant to stay active.
    lifetime: pack && !(pack.state === 'draft' && isOver(pack.until)) ? KEEP : '30',
    date: '',
    byEmail: Boolean(pack?.emails.length),
    emails: pack?.emails.join('\n') ?? '',
  })
  // The server whose address the link has, by node id; '' is this one. A new one starts with what its sender chose last.
  // Offered only to who may send files of this vault that way; the one it has stays in the list, to choose this server instead.
  const servers = serversFor(options?.server_vaults.includes(vault.id) ? options.servers : [], pack?.via)
  const [chosen, setChosen] = useState<string | null>(pack ? (pack.via?.node_id ?? '') : null)
  const via = servers.find(s => s.node_id === (chosen ?? localStorage.getItem(LAST_SERVER)))?.node_id ?? ''
  const denied = (id?: string) => Boolean(id && pack?.viaDenied && id === pack.via?.node_id)
  const set = <K extends keyof typeof form>(key: K, value: (typeof form)[K]) => setForm(f => ({ ...f, [key]: value }))
  const [busy, setBusy] = useState<'draft' | 'send' | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [url, setUrl] = useState<string | null>(null)

  // What was sent stays as it is until something else is picked. A draft is packed again each time it is saved.
  const repicked = selection !== start
  const packed = pack && pack.state !== 'draft' && !repicked ? pack : undefined
  const { files, size } = packed ?? totals(selection)
  const until = untilOf(form.lifetime, form.date, pack?.until ?? null)
  const preview = {
    name: form.name.trim(),
    recipient: form.recipient.trim(),
    sender: form.sender.trim(),
    message: form.message.trim(),
    until,
    contents:
      packed ? packed.contents
      : groupsOf(selection).map(group => {
          const { files, size } = groupTotals(group)
          return { name: group.root.name, kind: group.root.kind, files: files ?? 0, size: size ?? 0 }
        }),
    files,
    size,
  }
  const emails = form.byEmail ? addresses(form.emails) : []
  // Nobody listed would mean that anybody can open it, so not even a draft is saved like that.
  const savable = selection.length > 0 && Boolean(form.name.trim()) && (!form.byEmail || emails.length > 0)
  const ready = savable && (form.lifetime !== 'date' || Boolean(form.date))

  const save = async (draft: boolean) => {
    setBusy(draft ? 'draft' : 'send')
    setError(null)
    try {
      const { name, recipient, sender, message } = preview
      const sent = pack && pack.state !== 'draft'
      const saved = await savePackage({
        id: pack?.id,
        vaultId: vault.id,
        name,
        recipient,
        sender,
        message,
        emails,
        via: via || null,
        // An end that was passed already is left alone: only a new one is checked.
        ...(form.lifetime === KEEP ? {} : { until }),
        ...(sent ? {} : { draft }),
        // A draft is packed again each time, so what is sent is what the folders hold then.
        ...(repicked || !sent ? { selection } : {}),
      })
      localStorage.setItem(LAST_SERVER, via)
      if (sent || !saved.url) router.push(NAME.href)
      else setUrl(saved.url)
    } catch (err) {
      setError(err)
    } finally {
      setBusy(null)
    }
  }

  const switchVault = async (id: number) => {
    if (selection.length && !(await confirm({ title: 'Start over in another vault?', description: `A ${NAME.one} holds files of one vault. What you picked so far is cleared.`, confirmLabel: 'Switch vault', tone: 'primary' }))) return
    setSelection([])
    setVaultId(id)
  }

  if (url) return <Ready url={url} name={preview.name} recipient={preview.recipient} until={until} emails={emails} />

  return (
    <div className="flex h-[calc(100dvh-6.5rem)] min-h-[34rem] flex-col">
      <header className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-3">
        <Link href={NAME.href} aria-label={`Back to ${NAME.many}`} className="grid size-9 shrink-0 place-items-center rounded-control border border-line hover:bg-surface-2">
          <ArrowLeftIcon className="size-4" aria-hidden />
        </Link>
        <h1 className="min-w-0 truncate text-xl font-semibold tracking-tight text-fg">{pack?.name || `New ${NAME.one}`}</h1>
        <Steps step={step} onStep={setStep} canWrap={selection.length > 0} />
        {step === 'pick' && !pack && vaults.length > 1 ? (
          <div className="w-48">
            <Select aria-label="Vault" value={vault.id} onChange={e => void switchVault(Number(e.target.value))}>
              {vaults.map(v => (
                <option key={v.id} value={v.id}>
                  {v.name}
                </option>
              ))}
            </Select>
          </div>
        ) : null}
      </header>

      {step === 'pick' ? (
        <div className="grid min-h-0 flex-1 gap-4 max-lg:grid-rows-[minmax(0,1fr)_auto] lg:grid-cols-[minmax(0,1fr)_22rem]">
          <VaultTree
            source={source}
            search={(query, signal) => searchVault(vault.id, query, signal)}
            selection={selection}
            onChange={setSelection}
            startPath={startPath}
          />
          <ContentsPanel
            selection={selection}
            packed={packed}
            onChange={setSelection}
            className="max-lg:max-h-72"
            footer={
              <>
                {packed && added ? (
                  <p className="mt-2 text-xs text-fg-subtle">
                    {countFiles(added)} came into these folders since.{' '}
                    <button type="button" className="text-accent-text hover:underline" onClick={() => setSelection([...selection])}>
                      Take {added === 1 ? 'it' : 'them'} in
                    </button>
                  </p>
                ) : null}
                <Button variant="primary" className="mt-3 w-full" disabled={!selection.length} onClick={() => setStep('wrap')}>
                  {pack ? 'Review and save' : 'Wrap it up'} <ChevronRightIcon aria-hidden />
                </Button>
              </>
            }
          />
        </div>
      ) : (
        <div className="grid min-h-0 flex-1 gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,30rem)]">
          <form
            className="panel flex min-h-0 flex-col overflow-hidden"
            onSubmit={event => {
              event.preventDefault()
              if (ready) void save(false)
            }}>
            <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-5 scrollbar-thin">
              <Field label="Name" htmlFor="package-name" hint="The title they see, and the name of the file they download.">
                <Input id="package-name" value={form.name} maxLength={160} autoFocus placeholder="Films for Alex" onChange={e => set('name', e.target.value)} />
              </Field>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label="For" htmlFor="package-for">
                  <Input id="package-for" value={form.recipient} maxLength={160} placeholder="Alex" onChange={e => set('recipient', e.target.value)} />
                </Field>
                <Field label="From" htmlFor="package-from">
                  <Input id="package-from" value={form.sender} maxLength={160} onChange={e => set('sender', e.target.value)} />
                </Field>
              </div>
              <Field label="Message" htmlFor="package-message">
                <Textarea id="package-message" value={form.message} maxLength={2000} rows={3} placeholder="Optional" onChange={e => set('message', e.target.value)} />
              </Field>
              <div className="grid gap-4 border-t border-line pt-5 sm:grid-cols-2">
                <Field label="Stays active for" htmlFor="package-until" hint={until ? `Until ${formatDate(until)}. You can extend or end it any time.` : 'You can end it any time.'}>
                  <Select id="package-until" value={form.lifetime} onChange={e => set('lifetime', e.target.value)}>
                    {pack ? <option value={KEEP}>{pack.until ? `As now, until ${formatDate(pack.until)}` : 'As now, until I end it'}</option> : null}
                    {LIFETIMES.map(l => (
                      <option key={l.value} value={l.value}>
                        {pack && Number(l.value) ? `${l.label} from now` : l.label}
                      </option>
                    ))}
                  </Select>
                </Field>
                {form.lifetime === 'date' ? (
                  <Field label="Until" htmlFor="package-date">
                    <Input id="package-date" type="date" value={form.date} min={today()} onChange={e => set('date', e.target.value)} />
                  </Field>
                ) : null}
              </div>
              {servers.length ? (
                <Field
                  label="Link opens at"
                  htmlFor="package-via"
                  hint={
                    denied(via) ? `You may not send files of this vault that way any more. Choose this server, or ask an admin for the permission “${THROUGH_SERVER}”.`
                    : via ? 'The files are sent from here while they are downloaded, so this server has to be on. The other one passes them on and keeps nothing, but whoever runs it could read them.'
                    : 'Whoever gets it has to be able to reach this server.'
                  }>
                  <Select id="package-via" value={via} onChange={e => setChosen(e.target.value)}>
                    <option value="">This server ({window.location.host})</option>
                    {servers.map(s => (
                      <option key={s.node_id} value={s.node_id}>
                        {s.name} ({denied(s.node_id) ? 'not allowed any more' : s.url ? hostOf(s.url) : 'not available at the moment'})
                      </option>
                    ))}
                  </Select>
                </Field>
              ) : null}
              <div className="space-y-3">
                <SwitchRow
                  id="package-email"
                  label="Confirm by email"
                  hint={
                    email?.available !== false ? 'Only the people you list can open it. They get a one-time code by email.'
                    : (
                      <>
                        {email.reason === 'disabled' ? 'Not available: links with an email check are switched off on this server.' : 'Not available: this server can’t send email yet.'}{' '}
                        <Link href="/settings" className="text-accent-text hover:underline">
                          {email.reason === 'disabled' ? 'Open settings' : 'Set up email'}
                        </Link>
                      </>
                    )
                  }
                  checked={form.byEmail}
                  disabled={!email || (!email.available && !form.byEmail)}
                  onCheckedChange={on => set('byEmail', on)}
                />
                {form.byEmail ? (
                  <Field label="Addresses" htmlFor="package-emails" hint={emails.length ? 'One per line.' : 'One per line. Add at least one.'}>
                    <Textarea id="package-emails" rows={2} value={form.emails} onChange={e => set('emails', e.target.value)} placeholder="alex@example.com" />
                  </Field>
                ) : null}
              </div>
              <InlineError error={error} />
            </div>
            <footer className="flex flex-wrap items-center justify-end gap-2 border-t border-line px-5 py-3.5">
              {!pack || pack.state === 'draft' ? (
                <Button variant="ghost" loading={busy === 'draft'} disabled={!savable} onClick={() => void save(true)}>
                  Save as draft
                </Button>
              ) : null}
              <Button type="submit" variant="primary" loading={busy === 'send'} disabled={!ready}>
                <GiftIcon aria-hidden /> {pack && pack.state !== 'draft' ? 'Save changes' : 'Create link'}
              </Button>
            </footer>
          </form>
          <section aria-label="What they will see" className="hidden min-h-0 flex-col overflow-hidden rounded-card border border-line lg:flex">
            <p className="border-b border-line px-4 py-2.5 text-xs text-fg-subtle">What {preview.recipient || 'they'} will see</p>
            <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin" inert>
              <RecipientFrame className="min-h-full sm:py-8">
                <RecipientCard pack={preview} single={preview.contents.length === 1 && preview.contents[0].kind === 'file'} />
              </RecipientFrame>
            </div>
          </section>
        </div>
      )}
    </div>
  )
}

const Steps = ({ step, onStep, canWrap }: { step: Step; onStep: (s: Step) => void; canWrap: boolean }) => (
  <ol className="mr-auto flex items-center gap-1 text-[13px]">
    {([['pick', 'Pick files'], ['wrap', 'Wrap it up']] as const).map(([key, label], i) => (
      <li key={key} className="flex items-center gap-1">
        {i ? <ChevronRightIcon className="size-3 text-fg-faint" aria-hidden /> : null}
        <button
          type="button"
          disabled={key === 'wrap' && !canWrap}
          aria-current={step === key ? 'step' : undefined}
          onClick={() => onStep(key)}
          className="rounded-control px-2.5 py-1 text-fg-subtle enabled:hover:text-fg disabled:opacity-50 aria-[current=step]:bg-surface-3 aria-[current=step]:text-fg">
          {label}
        </button>
      </li>
    ))}
  </ol>
)

const Ready = ({ url, name, recipient, until, emails }: { url: string; name: string; recipient: string; until: string | null; emails: string[] }) => (
  <div className="mx-auto mt-[8vh] max-w-lg">
    <div className="panel p-8 text-center">
      <div className="mx-auto grid size-14 place-items-center rounded-2xl border border-accent-line bg-accent-soft text-accent-text">
        <GiftIcon className="size-6" aria-hidden />
      </div>
      <h1 className="mt-5 text-xl font-semibold tracking-tight text-fg">“{name}” is ready</h1>
      <p className="mx-auto mt-2 max-w-sm text-sm text-pretty text-fg-subtle">
        Send this link to {recipient || 'whoever it is for'}. {emails.length ? 'Only the addresses you listed can open it' : 'Whoever has it can download the files'}
        {until ? ` until ${formatDate(until)}` : ', until you end it'}.
      </p>
      <CopyUrl url={url} className="mt-6 text-left" />
      <p className="mt-3 text-xs text-fg-faint">You can copy it again from {NAME.Many}.</p>
      <div className="mt-6 flex justify-center gap-2">
        <Button asChild variant="ghost">
          <a href={url} target="_blank" rel="noreferrer">
            See it as they do
          </a>
        </Button>
        <Button asChild>
          <Link href={NAME.href}>Done</Link>
        </Button>
      </div>
    </div>
  </div>
)
