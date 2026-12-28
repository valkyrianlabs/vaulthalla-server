'use client'

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import Link from 'next/link'
import { useRouter, useSearchParams } from 'next/navigation'
import { api } from '@/lib/session'
import { invalidate, useWs } from '@/lib/query'
import { useHelloCapability } from '@/lib/hello'
import { errorMessage } from '@/lib/ws/errors'
import { cn } from '@/util/cn'
import { Button } from '@/components/ui/Button'
import { Field, Input } from '@/components/ui/Field'
import { EmptyState, QueryState } from '@/components/ui/State'
import { Spinner } from '@/components/ui/Spinner'
import { CheckIcon, ChevronLeftIcon } from '@/components/ui/icons'
import { useIsSuperAdmin } from '@/features/cost/queries'
import { KeysHelp } from '@/features/setup/KeysHelp'
import { isAmount } from '@/features/setup/model'
import { confirmed } from '@/features/trash/confirmed'
import {
  ALL, answerOf, before, next, ONE_VAULT, partOf, partsFor, search, searchVaults, sentence, vaultOf, vaultsFor,
  type Catalog, type Picked, type Question, type Review,
} from '@/features/settings/change/model'

// Settings → "Change something step by step": one question per screen, the answers so far as a sentence on top. For people
// who'd rather be asked than look for it on the Settings page, which has everything.

const KEYS = ['topic', 'part', 'vault', 'choice', 'amount'] as const
const origin = () => (window.location.protocol === 'https:' ? { origin: window.location.origin } : {})

const show = (picked: Picked) => {
  const url = new URL(window.location.href)
  for (const key of KEYS) url.searchParams.delete(key)
  for (const key of KEYS) if (picked[key]) url.searchParams.set(key, picked[key])
  window.history.pushState(null, '', `${url.pathname}${url.search}`)
}

type Option = { id: string; title: string; text?: string; value?: string; notes?: string[]; off?: boolean; onPick: () => void }

// One column of buttons, each with the number that picks it.
const Options = ({ options, label }: { options: Option[]; label: string }) => (
  <ul aria-label={label} className="flex flex-col gap-2">
    {options.map((o, i) => (
      <li key={o.id}>
        <button
          type="button"
          data-option={o.off ? undefined : i + 1}
          aria-disabled={o.off || undefined}
          onClick={o.off ? undefined : o.onPick}
          className={cn(
            'group flex min-h-14 w-full items-center gap-4 rounded-card border border-line-strong bg-surface-1 px-4 py-3 text-left transition-colors',
            o.off ? 'cursor-not-allowed opacity-70' : 'hover:border-accent-line hover:bg-surface-2 focus-visible:border-accent-line focus-visible:bg-surface-2',
          )}>
          <kbd aria-hidden className="grid size-6 shrink-0 place-items-center rounded-md border border-line-strong font-mono text-xs text-fg-subtle group-hover:text-accent-text group-focus-visible:text-accent-text">
            {i < 9 ? i + 1 : '·'}
          </kbd>
          <span className="min-w-0 flex-1">
            <span className="block text-[15px] font-medium text-fg">{o.title}</span>
            {o.text ? <span className="block text-[13px] text-fg-muted">{o.text}</span> : null}
          </span>
          {o.notes?.length ? <span className="shrink-0 text-right text-xs text-accent-text">{o.notes.map(n => <span key={n} className="block">{n}</span>)}</span> : null}
          {o.value ? <span className="max-w-[45%] shrink-0 text-right text-sm text-fg-muted">{o.value}</span> : null}
        </button>
      </li>
    ))}
  </ul>
)

const Title = ({ children, text }: { children: React.ReactNode; text?: React.ReactNode }) => (
  <header className="mb-4">
    <h2 tabIndex={-1} data-step-title className="text-lg font-semibold tracking-tight text-fg outline-none">{children}</h2>
    {text ? <p className="mt-1 text-sm text-fg-muted">{text}</p> : null}
  </header>
)

const Failure = ({ error }: { error: string | null }) => (error ? <p role="alert" className="mt-4 text-sm text-danger">{error}</p> : null)

const Topics = ({ catalog, go }: { catalog: Catalog; go: (picked: Picked) => void }) => {
  const router = useRouter()
  const [typed, setTyped] = useState('')
  const input = useRef<HTMLInputElement>(null)
  // Not on a phone, where it would open the keyboard over the list.
  useEffect(() => {
    if (window.matchMedia('(pointer: fine)').matches) input.current?.focus({ preventScroll: true })
  }, [])
  const found: Option[] = [
    ...search(catalog, typed).map(part => ({
      id: part.id, title: part.name, value: answerOf(catalog, part, {}),
      onPick: () => go({ part: part.id }),
    })),
    ...searchVaults(catalog, typed).map(vault => ({
      id: `vault-${vault.id}`, title: vault.name, text: 'Only this vault', onPick: () => go({ topic: ONE_VAULT, vault: String(vault.id) }),
    })),
  ].slice(0, 7)
  const topics: Option[] = [
    ...catalog.topics.filter(t => t.id !== ONE_VAULT || catalog.vaults.length).map(t => ({ id: t.id, title: t.title, text: t.text, onPick: () => go({ topic: t.id }) })),
    { id: 'guide', title: 'Go through the whole guide again', text: 'It starts with what is set now.', onPick: () => router.push(`/setup?at=${catalog.parts[0].id}`) },
  ]
  const nothing = !!typed.trim() && !found.length
  return (
    <>
      <Title>What would you like to change?</Title>
      <form
        role="search"
        className="relative mb-4"
        onSubmit={event => {
          event.preventDefault()
          found[0]?.onPick()
        }}>
        <span aria-hidden className="pointer-events-none absolute top-1/2 left-4 -translate-y-1/2 font-mono text-accent-text">›</span>
        <Input
          ref={input}
          value={typed}
          onChange={event => setTyped(event.target.value)}
          aria-label="Type what you’re looking for"
          placeholder="Type a word, such as trash or price, or pick one"
          autoComplete="off"
          spellCheck={false}
          className="h-12 pl-9 text-base"
        />
      </form>
      {nothing ? <p role="status" className="mb-4 text-sm text-fg-muted">Nothing goes by that name. Try another word, or pick one of these.</p> : null}
      <Options label={found.length ? 'Settings that fit' : 'What to change'} options={found.length ? found : topics} />
    </>
  )
}

const Parts = ({ catalog, picked, go }: { catalog: Catalog; picked: Picked; go: (picked: Picked) => void }) => (
  <>
    <Title>Which part?</Title>
    <Options
      label="Settings"
      options={partsFor(catalog, picked).map(p => ({ id: p.id, title: p.name, value: answerOf(catalog, p, picked), onPick: () => go({ ...picked, part: p.id }) }))}
    />
  </>
)

const Vaults = ({ catalog, picked, go }: { catalog: Catalog; picked: Picked; go: (picked: Picked) => void }) => {
  const [typed, setTyped] = useState('')
  const part = partOf(catalog, picked.part)
  const vaults = part ? vaultsFor(catalog, part) : catalog.vaults
  const fitting = typed.trim() ? searchVaults({ ...catalog, vaults }, typed) : vaults
  const own = part ? vaults.filter(v => v.parts.find(p => p.id === part.id)?.own).length : 0
  const all: Option[] =
    part?.server && !typed.trim() ?
      [{ id: ALL, title: 'All vaults', text: own ? `Except ${own === 1 ? 'the one that has its' : `the ${own} that have their`} own.` : undefined, value: part.answer, onPick: () => go({ ...picked, vault: ALL }) }]
    : []
  return (
    <>
      <Title>{part ? 'For which vaults?' : 'Which vault?'}</Title>
      {!vaults.length ? <p className="text-sm text-fg-muted">There is no vault yet.</p> : null}
      {vaults.length > 8 ?
        <Field label="Find a vault" htmlFor="change-vault" className="mb-4">
          <Input id="change-vault" value={typed} onChange={event => setTyped(event.target.value)} autoComplete="off" />
        </Field>
      : null}
      <Options
        label="Vaults"
        options={[
          ...all,
          ...fitting.map(v => ({ id: String(v.id), title: v.name, value: part ? v.parts.find(p => p.id === part.id)?.answer : undefined, onPick: () => go({ ...picked, vault: String(v.id) }) })),
        ]}
      />
    </>
  )
}

const Ask = ({ question, picked, go, onDone }: { question: Question; picked: Picked; go: (picked: Picked) => void; onDone: () => void }) => {
  const router = useRouter()
  const [help, setHelp] = useState('')
  const pick = (id: string) => {
    if (question.id === 'keys') return id === 'later' ? onDone() : setHelp(id)
    if (question.id === 'place') return router.push(`/vaults/${picked.vault}/settings#remote-storage`)
    go({ ...picked, choice: id })
  }
  return (
    <>
      <Title text={question.text}>{question.title}</Title>
      {!question.current && question.answer ? <p className="mb-4 text-sm text-fg">Set now: {question.answer}</p> : null}
      <Options
        label={question.title}
        options={question.choices.map(c => ({
          id: c.id,
          title: c.title,
          text: c.unavailable && c.id !== question.current ? c.unavailable : c.text,
          notes: [c.id === question.current ? 'Set now' : '', c.id === question.recommended ? 'Recommended' : ''].filter(Boolean),
          off: !!c.unavailable && c.id !== question.current,
          onPick: () => pick(c.id),
        }))}
      />
      {help ?
        <div className="mt-5" role="status">
          <KeysHelp choice={help} />
          <Button className="mt-4" onClick={onDone}>Done</Button>
        </div>
      : null}
      <p className="mt-5 text-sm text-fg-muted">
        <span className="font-semibold text-fg">Keep in mind:</span> {question.keep_in_mind}
      </p>
      {question.keys.length ? <p className="mt-3 font-mono text-xs break-all text-fg-subtle">{question.keys.join('  ')}</p> : null}
    </>
  )
}

const Amount = ({ question, picked, go }: { question: Question; picked: Picked; go: (picked: Picked) => void }) => {
  const [amount, setAmount] = useState(question.value ?? '')
  const valid = isAmount(amount)
  return (
    <form
      noValidate
      onSubmit={event => {
        event.preventDefault()
        if (valid) go({ ...picked, amount })
      }}>
      <Title>Above how many dollars a month?</Title>
      <Field label="Dollars a month" htmlFor="change-amount" className="max-w-48" error={amount && !valid ? 'Enter an amount such as 10 or 12.50.' : undefined}>
        <Input id="change-amount" autoFocus inputMode="decimal" value={amount} onChange={event => setAmount(event.target.value.trim())} />
      </Field>
      <Button type="submit" variant="primary" size="lg" className="mt-5" disabled={!valid}>Continue</Button>
    </form>
  )
}

const FromTo = ({ from, to }: { from: string; to: string }) => (
  <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xl font-semibold tracking-tight">
    <span className="text-fg-subtle line-through decoration-1"><span className="sr-only">Now: </span>{from || 'Nothing'}</span>
    <span aria-hidden className="text-fg-faint">→</span>
    <span className="text-accent-text"><span className="sr-only">Then: </span>{to}</span>
  </p>
)

const ReviewStep = ({ review, name, where, busy, error, onSave, onOther }: { review: Review; name: string; where: string; busy: boolean; error: string | null; onSave: () => void; onOther: () => void }) => {
  const save = useRef<HTMLButtonElement>(null)
  useEffect(() => save.current?.focus({ preventScroll: true }), [])
  return (
    <>
      <Title>{review.same ? 'That is set already.' : 'Is this right?'}</Title>
      <div className="rounded-card border border-line-strong bg-surface-1 p-5">
        <p className="mb-1.5 text-[13px] text-fg-muted">{name}{where ? ` · ${where}` : ''}</p>
        {review.same ? <p className="text-xl font-semibold tracking-tight text-fg">{review.from}</p> : <FromTo from={review.from} to={review.to} />}
        {review.effects.length ?
          <ul className="mt-4 space-y-1.5 border-t border-line pt-4 text-sm text-fg-muted">
            {review.effects.map(text => <li key={text}>{text}</li>)}
          </ul>
        : null}
      </div>
      {review.gone ?
        <p role="note" className="mt-3 rounded-card border border-warn-line bg-warn-soft px-5 py-4 text-sm text-fg">{review.gone}</p>
      : null}
      <div className="mt-5 flex flex-wrap items-center gap-2">
        {review.same ? null : <Button ref={save} variant="primary" size="lg" loading={busy} onClick={onSave}>Save</Button>}
        <Button variant={review.same ? 'secondary' : 'ghost'} size="lg" onClick={onOther}>Choose something else</Button>
      </div>
      <Failure error={error} />
    </>
  )
}

// `at`: the address it was saved at. The browser's Back leaves it.
type Saved = { at: string; from: string; to: string; undo: string | null; name: string; undone?: boolean }

const Done = ({ saved, busy, error, onUndo, onAgain }: { saved: Saved; busy: boolean; error: string | null; onUndo: () => void; onAgain: () => void }) => {
  const router = useRouter()
  return (
    <>
      <p role="status" className="mb-6 flex items-center gap-3">
        <span aria-hidden className="grid size-9 shrink-0 place-items-center rounded-full border border-accent-line bg-accent-soft text-accent-text"><CheckIcon className="size-4" /></span>
        <span>
          <span className="block text-lg font-semibold tracking-tight text-fg">{saved.undone ? 'Undone.' : 'Saved.'}</span>
          <span className="block text-sm text-fg-muted">{saved.name}: {saved.to}{saved.undone ? ', as before' : ''}</span>
        </span>
      </p>
      <Title>Anything else?</Title>
      <Options
        label="Anything else?"
        options={[
          { id: 'again', title: 'Change something else', onPick: onAgain },
          ...(saved.undo ? [{ id: 'undo', title: 'Undo', text: `Back to: ${saved.from}`, onPick: onUndo }] : []),
          { id: 'close', title: 'No, that’s all', onPick: () => router.push('/settings') },
        ]}
      />
      {busy ? <Spinner className="mt-4 size-5" label="Undoing" /> : null}
      <Failure error={error} />
    </>
  )
}

const Flow = ({ catalog }: { catalog: Catalog }) => {
  const params = useSearchParams()
  const key = params?.toString() ?? ''
  const { picked, step } = useMemo(() => {
    const at = new URLSearchParams(key)
    return next(catalog, Object.fromEntries(KEYS.map(k => [k, at.get(k) ?? undefined])))
  }, [catalog, key])
  const [last, setSaved] = useState<Saved | null>(null)
  const saved = last?.at === key ? last : null
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const box = useRef<HTMLDivElement>(null)

  const vault = vaultOf(catalog, picked.vault)
  const of = { part: picked.part ?? '', vault_id: vault?.id ?? null, ...origin() }
  const change = { ...of, choice: picked.choice ?? '', value: picked.amount ?? null }
  const asked = !!picked.part && !!picked.vault
  const question = useWs('settings.change.question', of, { enabled: asked && !saved, staleTime: 0, retry: false })
  const review = useWs('settings.change.review', change, { enabled: step === 'review' && !saved, staleTime: 0, gcTime: 0, retry: false })
  const choice = question.data?.question.choices.find(c => c.id === picked.choice)
  const crumbs = sentence(catalog, picked, choice?.title)

  const go = useCallback((to: Picked) => {
    setError(null)
    setSaved(null)
    show(to)
  }, [])
  const back = useCallback(() => {
    if (saved) return go({})
    const end = crumbs.at(-1)
    if (end) go(before(picked, end.key))
  }, [saved, crumbs, picked, go])

  // Another question: the keyboard goes to it, and so do the eyes. What takes the focus itself keeps it.
  const at = saved ? `saved${saved.undone}` : `${step}${key}`
  const first = useRef(true)
  useEffect(() => {
    if (first.current) {
      first.current = false
      return
    }
    if (!box.current?.contains(document.activeElement) || document.activeElement === document.body)
      box.current?.querySelector<HTMLElement>('[data-step-title]')?.focus({ preventScroll: true })
    window.scrollTo(0, 0)
  }, [at])

  // Numbers pick, arrows move, Escape goes back. A field with something in it keeps its keys.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey || document.querySelector('[role="dialog"], [role="alertdialog"]')) return
      const target = event.target as HTMLElement
      const field = target instanceof HTMLInputElement ? target : null
      if (!field && target !== document.body && !box.current?.contains(target)) return
      const options = [...(box.current?.querySelectorAll<HTMLButtonElement>('[data-option]') ?? [])]
      const typing = !!field && (field.value !== '' || field.id === 'change-amount')
      if (event.key === 'Escape') {
        if (field?.value && field.id !== 'change-amount') return
        event.preventDefault()
        back()
      } else if (/^[1-9]$/.test(event.key) && !typing) {
        const wanted = options.find(o => o.dataset.option === event.key)
        if (!wanted) return
        event.preventDefault()
        wanted.click()
      } else if ((event.key === 'ArrowDown' || event.key === 'ArrowUp') && options.length) {
        event.preventDefault()
        const now = options.indexOf(document.activeElement as HTMLButtonElement)
        const to = event.key === 'ArrowDown' ? now + 1 : now < 0 ? options.length - 1 : now - 1
        if (to < 0) box.current?.querySelector<HTMLInputElement>('input')?.focus()
        else options[Math.min(to, options.length - 1)].focus()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [back])

  const run = async (action: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    try {
      await action()
    } catch (e) {
      setError(errorMessage(e))
    } finally {
      setBusy(false)
    }
  }
  // Everything that shows a setting; the Settings page never reads them again by itself.
  const changed = () => invalidate('settings.change.get', 'settings.change.question', 'settings.get', 'setup.guide.get', 'trash.server.get', 'trash.keep.get',
    'storage.vault.list', 'storage.vault.get', 'vault.recovery.status', 'pricing.source.get', 'pricing.status', 'pricing.budget.policy.list')
  const name = partOf(catalog, picked.part)?.name ?? ''
  const where = vault ? vault.name : picked.vault === ALL && partOf(catalog, picked.part)?.vault ? 'All vaults' : ''
  const save = () => run(async () => {
    const send = (confirm: boolean) => api.send('settings.change.save', { ...change, confirm: confirm || !!review.data?.gone })
    let answer: Awaited<ReturnType<typeof send>> | undefined
    // The review said what goes. Only when that is news by now does the server's question come up.
    if (await confirmed('trash_keep_less', { title: 'Keep less in the trash?', confirmLabel: 'Save' }, async confirm => { answer = await send(confirm) }))
      setSaved({ at: key, from: answer!.from, to: answer!.to, undo: answer!.undo, name: where ? `${name}, ${where}` : name })
    await changed()
  })
  const undo = () => run(async () => {
    const send = (confirm: boolean) => api.send('settings.change.undo', { undo: saved!.undo!, confirm })
    let answer: Awaited<ReturnType<typeof send>> | undefined
    if (await confirmed('trash_keep_less', { title: 'Keep less in the trash?', confirmLabel: 'Undo' }, async confirm => { answer = await send(confirm) }))
      setSaved({ ...saved!, to: answer!.to, undo: null, undone: true })
    await changed()
  })

  const waiting = (asked && question.isPending) || (step === 'review' && review.isPending)
  const refused = asked ? (question.error ?? (step === 'review' ? review.error : null)) : null
  return (
    <div ref={box} className="mx-auto w-full max-w-2xl pb-16 sm:pt-8" data-testid="settings-change">
      <div className={cn('flex items-start justify-between gap-6', crumbs.length && !saved ? 'mb-4' : 'mb-8')}>
        <h1 className={cn('min-w-0 flex-1 leading-relaxed font-semibold tracking-tight text-fg', crumbs.length > 1 ? 'text-lg sm:text-xl' : 'text-2xl sm:text-[28px]')}>
          I’d like to change{' '}
          {crumbs.map((c, i) => (
            <React.Fragment key={c.key}>
              {i ? <span className="text-fg-faint"> › </span> : null}
              <button
                type="button"
                onClick={() => go(before(picked, c.key))}
                title="Choose this again"
                className="rounded-sm text-left text-accent-text underline decoration-accent-line decoration-dotted decoration-2 underline-offset-[6px] hover:decoration-solid">
                {c.text}
              </button>
            </React.Fragment>
          ))}
          {step === 'review' || saved ? '.' : <span className="text-fg-faint">{crumbs.length ? ' › …' : '…'}</span>}
        </h1>
        <Link href="/settings" className="mt-2 shrink-0 text-[13px] text-fg-subtle hover:text-fg hover:underline">All settings</Link>
      </div>
      {/* The sentence leads back as well, but not everybody will guess that. */}
      {crumbs.length && !saved ?
        <Button variant="ghost" className="mb-4 -ml-3 pl-2" onClick={back}><ChevronLeftIcon className="size-3.5" />Back</Button>
      : null}
      {saved ?
        <Done saved={saved} busy={busy} error={error} onUndo={undo} onAgain={() => go({})} />
      : refused ?
        <p role="alert" className="text-sm text-danger">{errorMessage(refused)}</p>
      : waiting ?
        <Spinner className="size-5" label="Loading" />
      : step === 'topic' ?
        <Topics catalog={catalog} go={go} />
      : step === 'part' ?
        <Parts catalog={catalog} picked={picked} go={go} />
      : step === 'vault' ?
        <Vaults catalog={catalog} picked={picked} go={go} />
      : step === 'question' ?
        <Ask key={key} question={question.data!.question} picked={picked} go={go} onDone={() => go({})} />
      : step === 'amount' ?
        <Amount question={question.data!.question} picked={picked} go={go} />
      : <ReviewStep key={key} review={review.data!} name={name} where={where} busy={busy} error={error} onSave={save} onOther={() => go(before(picked, 'choice'))} />}
      {saved || step === 'amount' || step === 'review' ? null : (
        <p aria-hidden className="mt-6 hidden text-xs text-fg-subtle pointer-fine:block">
          Pick with a number, or with ↑ ↓ and Enter.{crumbs.length ? ' Esc goes back.' : ''}
        </p>
      )}
    </div>
  )
}

export const StepByStep = () => {
  const allowed = useIsSuperAdmin()
  const known = useHelloCapability('settings.change', allowed)
  const [payload] = useState(origin)
  const query = useWs('settings.change.get', payload, { enabled: allowed && known, staleTime: 0 })
  if (!allowed) return <EmptyState className="panel" title="You don't have access to this" description="Server settings are managed by super admins." />
  return <QueryState query={query}>{catalog => <Flow catalog={catalog} />}</QueryState>
}
