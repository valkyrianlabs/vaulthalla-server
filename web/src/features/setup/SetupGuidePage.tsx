'use client'

import React, { useEffect, useState } from 'react'
import Link from 'next/link'
import NextImage from 'next/image'
import { useRouter, useSearchParams } from 'next/navigation'
import { api } from '@/lib/session'
import { invalidate, queryClient, useWs, wsKey } from '@/lib/query'
import { replaceQuery } from '@/lib/url'
import { errorMessage } from '@/lib/ws/errors'
import { cn } from '@/util/cn'
import { Button } from '@/components/ui/Button'
import { Field, Input } from '@/components/ui/Field'
import { QueryState } from '@/components/ui/State'
import { CheckIcon } from '@/components/ui/icons'
import { confirmed } from '@/features/trash/confirmed'
import { CommandCopy } from '@/features/vaults/CommandCopy'
import {
  allQuestions, answeredIn, initialChoice, isAmount, needsSaving, neighbour, startAt, stepOf, SUMMARY,
  type Guide, type GuideQuestion, type GuideStep,
} from '@/features/setup/model'
import Logo from '@/public/vaulthalla-logo.png'

// Passkeys belong to the name this page is open under; without HTTPS there are none.
const guidePayload = () => (window.location.protocol === 'https:' ? { origin: window.location.origin } : {})

const Mark = ({ done, active, number }: { done: boolean; active?: boolean; number?: number }) => (
  <span
    aria-hidden
    className={cn(
      'grid size-5 shrink-0 place-items-center rounded-full border text-[11px] font-semibold',
      done ? 'border-accent-line bg-accent-soft text-accent-text' : active ? 'border-accent text-accent-text' : 'border-line-strong text-fg-muted',
    )}>
    {done ? <CheckIcon className="size-3" /> : number}
  </span>
)

const ChoiceCard = ({ question, choice, selected, onSelect }: { question: GuideQuestion; choice: GuideQuestion['choices'][number]; selected: boolean; onSelect: () => void }) => {
  const isSet = choice.id === question.current
  const blocked = !!choice.unavailable && !isSet
  const notes = [isSet ? 'Set now' : null, choice.id === question.recommended ? 'Recommended' : null].filter(Boolean)
  return (
    <label
      className={cn(
        'flex cursor-pointer flex-col rounded-card border border-line-strong bg-surface-1 p-4 transition-colors has-focus-visible:outline-2 has-focus-visible:outline-accent',
        selected ? 'border-accent-line bg-accent-soft' : 'hover:bg-surface-2',
        blocked && 'cursor-not-allowed opacity-70 hover:bg-surface-1',
      )}>
      <span className="flex items-center gap-2.5">
        <input type="radio" name={question.id} value={choice.id} checked={selected} disabled={blocked} onChange={onSelect} className="sr-only" />
        <span aria-hidden className={cn('grid size-4 shrink-0 place-items-center rounded-full border', selected ? 'border-accent bg-accent' : 'border-fg-subtle')}>
          {selected ? <span className="size-1.5 rounded-full bg-accent-ink" /> : null}
        </span>
        <span className={cn('text-[15px] font-medium', selected ? 'text-accent-text' : 'text-fg')}>{choice.title}</span>
      </span>
      <span className="mt-1 text-[13px] text-fg-muted">{blocked ? choice.unavailable : choice.text}</span>
      {notes.length ? <span className="mt-1.5 text-xs text-accent-text">{notes.join(' · ')}</span> : null}
    </label>
  )
}

// What the two ways to back up the keys look like. Neither passes them through the browser.
const KeysHelp = ({ choice }: { choice: string }) => {
  if (choice === 'desktop')
    return (
      <p className="text-sm text-fg-muted">
        Pair the Mac with this server on the <Link href="/devices" className="text-accent-text hover:underline">Devices</Link> page, then open Recovery Keys in Vaulthalla Desktop.
      </p>
    )
  if (choice !== 'command') return null
  return (
    <div className="text-sm text-fg-muted">
      <p>On the server, with your own GPG key:</p>
      <CommandCopy command="vh vault keys export all --recipient <your GPG key> --output vault-keys.json.gpg" label="Copy the command for the vault keys" />
      <CommandCopy command="vh secret export all --recipient <your GPG key> --output server-secrets.json.gpg" label="Copy the command for the server’s secrets" />
      <p className="mt-2">Then move both files off this machine.</p>
    </div>
  )
}

const QuestionCard = ({ guide, question, onSaved, onGo, onLeave }: {
  guide: Guide
  question: GuideQuestion
  onSaved: (guide: Guide) => void
  onGo: (to: string) => void
  onLeave: (href: string) => Promise<void>
}) => {
  const [choice, setChoice] = useState(() => initialChoice(question))
  const [amount, setAmount] = useState(question.value ?? '')
  const [vaultName, setVaultName] = useState('My files')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const asksAmount = question.id === 'cost_warning' && choice === 'on'
  const asksName = question.id === 'vault' && choice === 'disk' && !question.current && !question.answered
  const addsBucket = question.id === 'vault' && choice === 'bucket' && question.current !== 'bucket'
  // Every choice is out of reach (a setting each vault has for itself): nothing to answer here.
  const nothingToChoose = question.choices.every(c => c.unavailable)
  const saves = !nothingToChoose && needsSaving(question, choice, asksAmount ? amount : null)
  const invalid = (!choice && !nothingToChoose && !question.answered) || (asksAmount && !isAmount(amount)) || (asksName && !vaultName.trim())
  const next = neighbour(guide, question.id, 1) ?? SUMMARY
  const previous = neighbour(guide, question.id, -1)

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    if (invalid || busy) return
    if (!saves) return onGo(next)
    setBusy(true)
    setError(null)
    try {
      if (addsBucket) return await onLeave(guide.vault_id ? `/vaults/${guide.vault_id}/settings#remote-storage` : '/vaults/new?type=s3')
      if (asksName) {
        await api.send('storage.vault.add', { name: vaultName.trim(), type: 'local' })
        await invalidate('storage.vault.list', 'stats.system.storage')
      }
      const saved = await confirmed('trash_keep_less', { title: 'Keep less in the trash?', confirmLabel: 'Change' }, async confirm => {
        const answer = await api.send('setup.guide.answer', {
          question: question.id,
          choice,
          ...(asksAmount ? { value: amount } : {}),
          ...guidePayload(),
          ...(confirm ? { confirm } : {}),
        })
        onSaved(answer.guide)
      })
      if (saved) onGo(next)
    } catch (e) {
      setError(errorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  const only = nothingToChoose ? question.choices[0].unavailable : null
  return (
    <form onSubmit={submit} className="panel p-5 sm:p-6" data-testid="setup-question" noValidate>
      <h2 id="setup-question-title" className="text-xl font-semibold tracking-tight text-fg">{question.title}</h2>
      <p className="mt-1 max-w-2xl text-[15px] text-fg-muted">{question.text}</p>
      {only ? (
        <p className="mt-5 text-sm text-fg">{only}</p>
      ) : (
        <div role="radiogroup" aria-labelledby="setup-question-title" className={cn('mt-5 grid gap-3', question.choices.length === 2 ? 'sm:grid-cols-2' : question.choices.length === 3 ? 'md:grid-cols-3' : 'sm:grid-cols-2 xl:grid-cols-4')}>
          {question.choices.map(c => (
            <ChoiceCard key={c.id} question={question} choice={c} selected={c.id === choice} onSelect={() => setChoice(c.id)} />
          ))}
        </div>
      )}
      <div className="mt-5 flex flex-col gap-5 empty:hidden">
        {!question.current && question.answer && !only && question.id !== 'keys' && !asksName ? <p className="text-sm text-fg-muted">Set now: {question.answer}</p> : null}
        {asksAmount ? (
          <Field label="Dollars a month" htmlFor="setup-amount" className="max-w-48" error={amount && !isAmount(amount) ? 'Enter an amount such as 10 or 12.50.' : undefined}>
            <Input id="setup-amount" inputMode="decimal" value={amount} onChange={e => setAmount(e.target.value.trim())} />
          </Field>
        ) : null}
        {asksName ? (
          <Field label="Name" htmlFor="setup-vault-name" className="max-w-sm">
            <Input id="setup-vault-name" value={vaultName} onChange={e => setVaultName(e.target.value)} />
          </Field>
        ) : null}
        {question.id === 'keys' ? <KeysHelp choice={choice} /> : null}
        <p className="max-w-2xl text-sm text-fg-muted">
          <span className="font-semibold text-fg">Keep in mind:</span> {question.keep_in_mind}
        </p>
        {error ? <p role="alert" className="text-sm text-danger">{error}</p> : null}
      </div>
      <div className="mt-5 flex flex-wrap items-center justify-between gap-4 border-t border-line pt-4">
        <div className="min-w-0 flex-1 basis-60 text-xs text-fg-subtle">
          {question.applies ? <p>{question.applies}</p> : null}
          {question.keys.map(key => <p key={key} className="mt-0.5 font-mono break-all">{key}</p>)}
        </div>
        <div className="ml-auto flex items-center gap-2">
          {previous ? <Button variant="ghost" size="lg" onClick={() => onGo(previous)}>Back</Button> : null}
          <Button type="submit" variant="primary" size="lg" loading={busy} disabled={invalid}>
            {addsBucket ? 'Add a bucket' : asksName ? 'Create vault' : 'Continue'}
          </Button>
        </div>
      </div>
    </form>
  )
}

const Facts = ({ facts }: { facts: GuideStep['facts'] }) =>
  facts.length ? (
    <section className="mt-8 px-5">
      <h2 className="text-[13px] font-semibold text-fg">Good to know</h2>
      {facts.map(fact => (
        <p key={fact.text} className="mt-2 text-sm text-fg-muted">
          {fact.text} {fact.keys.map(key => <code key={key} className="mr-1.5 inline-block max-w-full font-mono text-xs break-all text-fg-subtle">{key}</code>)}
        </p>
      ))}
    </section>
  ) : null

const StepView = ({ guide, at, onSaved, onGo, onLeave }: { guide: Guide; at: string; onSaved: (guide: Guide) => void; onGo: (to: string) => void; onLeave: (href: string) => Promise<void> }) => {
  const step = stepOf(guide, at)
  return (
    <>
      <h1 className="mb-6 px-5 text-[28px] leading-tight font-semibold tracking-tight text-fg">{step.title}</h1>
      <div className="flex flex-col gap-1">
        {step.questions.map(q =>
          q.id === at ? (
            <QuestionCard key={q.id} guide={guide} question={q} onSaved={onSaved} onGo={onGo} onLeave={onLeave} />
          ) : (
            <button key={q.id} type="button" onClick={() => onGo(q.id)} className="flex w-full items-center gap-3 rounded-card px-5 py-3.5 text-left hover:bg-surface-1">
              <Mark done={q.answered} />
              <span className="flex-1 text-[15px] text-fg">{q.name}{q.answered ? <span className="sr-only">, answered</span> : null}</span>
              <span className={cn('text-right text-sm', q.answered ? 'text-fg' : 'text-fg-subtle')}>{q.answer}</span>
            </button>
          ),
        )}
      </div>
      <Facts facts={step.facts} />
    </>
  )
}

const OPEN_ACTION: Record<string, { label: string; question?: string; href?: string }> = {
  vault: { label: 'Create a vault', question: 'vault' },
  keys: { label: 'Back up', question: 'keys' },
  email: { label: 'Set up email', href: '/notifications' },
}

const Summary = ({ guide, onGo, onLeave }: { guide: Guide; onGo: (to: string) => void; onLeave: (href: string) => Promise<void> }) => (
  <>
    <div className="mb-8 flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 className="text-[28px] leading-tight font-semibold tracking-tight text-fg">{guide.answered === guide.total ? 'Your server is set up' : 'Your settings so far'}</h1>
        <p className="mt-1 text-[15px] text-fg-muted">You can change all of this later. The guide stays under Settings.</p>
      </div>
      <Button variant="primary" size="lg" onClick={() => onLeave('/files')}>Open my files</Button>
    </div>
    <section className="rounded-card border border-warn-line bg-warn-soft p-5" aria-labelledby="setup-open">
      <h2 id="setup-open" className="text-[15px] font-semibold text-fg">Still open</h2>
      {guide.open.map(item => {
        const action = OPEN_ACTION[item.id]
        return (
          <div key={item.id} className="mt-3 flex flex-wrap items-center justify-between gap-3">
            <p className="min-w-60 flex-1 text-sm text-fg-muted">
              <span className="font-semibold text-fg">{item.title}.</span> {item.text}
            </p>
            {action ? <Button onClick={() => (action.question ? onGo(action.question) : onLeave(action.href!))}>{action.label}</Button> : null}
          </div>
        )
      })}
    </section>
    <h2 className="mt-9 text-[15px] font-semibold text-fg">What is set</h2>
    <dl className="mt-1 grid gap-x-10 lg:grid-cols-2">
      {allQuestions(guide).map(q => (
        <div key={q.id} className="flex items-center gap-4 border-b border-line py-3 text-sm">
          <dt className="flex-1 text-fg-muted">{q.name}</dt>
          <dd className="text-right font-medium text-fg">{q.answer}</dd>
          <dd>
            <button type="button" onClick={() => onGo(q.id)} aria-label={`${q.answered ? 'Change' : 'Answer'}: ${q.name}`} className="text-[13px] font-medium text-accent-text hover:underline">
              {q.answered ? 'Change' : 'Answer'}
            </button>
          </dd>
        </div>
      ))}
    </dl>
    <h2 className="mt-9 text-[15px] font-semibold text-fg">Good to know</h2>
    <ul className="mt-3 grid gap-x-10 gap-y-4 lg:grid-cols-2">
      {guide.facts.map(fact => (
        <li key={fact.text} className="text-sm text-fg-muted">
          {fact.url ? (
            <a href={fact.url} target="_blank" rel="noreferrer" className="font-medium text-accent-text hover:underline">{fact.text}</a>
          ) : fact.text}
          {fact.keys.map(key => <code key={key} className="mt-0.5 block font-mono text-xs break-all text-fg-subtle">{key}</code>)}
        </li>
      ))}
    </ul>
  </>
)

const Walk = ({ guide, onSaved }: { guide: Guide; onSaved: (guide: Guide) => void }) => {
  const router = useRouter()
  const params = useSearchParams()
  const [start] = useState(() => startAt(guide))
  const wanted = params?.get('at')
  const at = wanted && (wanted === SUMMARY || allQuestions(guide).some(q => q.id === wanted)) ? wanted : start
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const done = guide.answered === guide.total
  const reopened = guide.status === 'finished'
  // The keys have no recommended setting: backing them up is something to do.
  const canRecommend = !reopened && allQuestions(guide).some(q => !q.answered && q.id !== 'keys')

  const remember = async (status: 'started' | 'later' | 'finished', question?: string) => {
    const state = await api.send('setup.guide.update', { status, ...(question ? { question } : {}) })
    queryClient.setQueryData(wsKey('setup.guide.state', null), state)
  }

  // Opening it is enough: a new server leads here once, not after every sign-in.
  useEffect(() => {
    if (guide.status === 'new' || guide.status === 'offered' || guide.status === 'dismissed') void remember('started').catch(() => undefined)
  }, [guide.status])
  useEffect(() => {
    if (at === SUMMARY && done && !reopened) void remember('finished').catch(() => undefined)
  }, [at, done, reopened])
  // Braces matter: newer browsers return a promise here, which React would take for a cleanup.
  useEffect(() => {
    window.scrollTo(0, 0)
  }, [at])

  const go = (to: string) => {
    setError(null)
    replaceQuery({ at: to })
  }
  const leave = async (href: string) => {
    if (!reopened && !done) await remember('later', at === SUMMARY ? undefined : at)
    router.push(href)
  }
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
  const takeRecommended = () => run(async () => {
    const answer = await api.send('setup.guide.recommended', guidePayload())
    onSaved(answer.guide)
    go(SUMMARY)
  })

  const activeStep = at === SUMMARY ? null : stepOf(guide, at).id
  const buttons = (
    <>
      {!canRecommend ? null : (
        <div>
          <Button className="w-full" size="lg" loading={busy} onClick={takeRecommended}>Use recommended settings</Button>
          <p className="mt-2 text-[13px] text-fg-subtle">For everything you haven’t answered yet.</p>
        </div>
      )}
      {error ? <p role="alert" className="text-sm text-danger">{error}</p> : null}
      <Button variant="ghost" className="w-full" onClick={() => run(() => leave('/files'))}>{done || reopened ? 'Close' : 'Finish later'}</Button>
    </>
  )
  return (
    <div className="flex min-h-dvh flex-col md:flex-row">
      <aside className="glass flex shrink-0 flex-col gap-5 border-y-0 border-l-0 p-5 md:sticky md:top-0 md:h-dvh md:w-[272px] md:overflow-y-auto">
        <div className="flex items-center gap-2.5">
          <NextImage src={Logo} alt="" width={30} height={30} priority className="size-[30px]" />
          <span className="text-[15px] font-semibold tracking-tight text-fg">Vaulthalla</span>
          <span className="ml-auto text-[13px] text-fg-subtle tabular md:hidden">{guide.answered} of {guide.total} answered</span>
        </div>
        <div className="hidden md:block">
          <p className="text-lg font-semibold text-fg">{reopened ? 'Setup guide' : 'Set up this server'}</p>
          <p className="mt-1 text-sm text-fg-subtle">
            {done || reopened ? 'You see what is set now. Nothing changes until you continue with another choice.' : `${guide.total} questions, about 5 to 10 minutes. Stop whenever you like, your answers are kept.`}
          </p>
        </div>
        <nav aria-label="Steps" className="hidden flex-col gap-1 md:flex">
          {guide.steps.map((step, index) => {
            const active = step.id === activeStep
            const complete = answeredIn(step) === step.questions.length
            return (
              <button key={step.id} type="button" aria-current={active ? 'step' : undefined}
                onClick={() => go((step.questions.find(q => !q.answered) ?? step.questions[0]).id)}
                className={cn('flex min-h-11 items-center gap-3 rounded-control px-2.5 py-2 text-left text-sm text-fg-muted hover:bg-surface-2 hover:text-fg', active && 'bg-accent-soft text-fg')}>
                <Mark done={complete} active={active} number={index + 1} />
                <span className="flex-1">{step.title}</span>
                <span className="text-xs text-fg-subtle tabular">{answeredIn(step)}/{step.questions.length}</span>
              </button>
            )
          })}
        </nav>
        <div className="mt-auto hidden flex-col gap-4 md:flex">{buttons}</div>
      </aside>
      <main id="main" className="min-w-0 flex-1 px-4 py-8 sm:px-8">
        <div className="mx-auto w-full max-w-[880px]">
          {at === SUMMARY ? (
            <Summary guide={guide} onGo={go} onLeave={href => run(() => leave(href))} />
          ) : (
            <StepView guide={guide} at={at} onSaved={onSaved} onGo={go} onLeave={leave} />
          )}
          <div className="mt-10 flex flex-col gap-4 md:hidden">{buttons}</div>
        </div>
      </main>
    </div>
  )
}

export const SetupGuidePage = () => {
  const [payload] = useState(guidePayload)
  const saved = (guide: Guide) => {
    queryClient.setQueryData(wsKey('setup.guide.get', payload), { guide })
    // The pages that show the same settings; Settings never reads them again by itself.
    void invalidate('settings.get', 'trash.server.get', 'pricing.source.get', 'pricing.status', 'pricing.budget.policy.list')
  }
  // Read again on coming back to the page: keys get backed up and vaults change elsewhere.
  const query = useWs('setup.guide.get', payload, { staleTime: 0, refetchOnWindowFocus: true })
  return (
    <QueryState query={query}>
      {({ guide }) => <Walk guide={guide} onSaved={saved} />}
    </QueryState>
  )
}
