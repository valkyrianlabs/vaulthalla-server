'use client'

import React, { useCallback, useEffect, useId, useRef, useState, useSyncExternalStore } from 'react'
import { flushSync } from 'react-dom'
import { cn } from '@/util/cn'
import { Button } from '@/components/ui/Button'
import { Input, Label, Textarea } from '@/components/ui/Field'
import { Spinner } from '@/components/ui/Spinner'
import { Badge } from '@/components/ui/Badge'
import {
  ArrowsRotateIcon,
  BanIcon,
  CircleCheckIcon,
  CircleExclamationIcon,
  ClockIcon,
  EyeIcon,
  EyeSlashIcon,
  LinkIcon,
  LockIcon,
  PlusIcon,
  ShieldKeyholeIcon,
  TrashIcon,
  TriangleExclamationIcon,
} from '@/components/ui/icons'
import { formatDateTime } from '@/lib/format'
import { importLockboxKey, parseLockboxHash, type LockboxLink } from '@/features/lockbox/link'
import { lockboxApi, openLockbox, sealAndSubmit, type OpenRequest } from '@/features/lockbox/lockboxSession'
import { classify, readState, type ClosedState } from '@/features/lockbox/outcome'
import { MAX_EXTRA, checkAnswers, parseTemplate, type AnswerProblem, type Answers, type ExtraRow, type TemplateField } from '@/features/lockbox/template'
import { uuidToBytes } from '@/features/lockbox/seal'
import Logo from '@/public/vaulthalla-logo.png'

// The public Lockbox page (design/core/lockbox.md, "Web"): the link's fragment carries the one-time token and the
// opener's public key; the template comes over `/ws/lockbox`; what the client types is sealed here (seal.ts) and only
// the sealed envelope is sent. The node never sees the values or the key.

const subscribeHash = (onChange: () => void) => {
  window.addEventListener('hashchange', onChange)
  return () => window.removeEventListener('hashchange', onChange)
}
const readHash = (): string | null => window.location.hash
const serverHash = (): string | null => null // not hydrated yet: the fragment is unknown, so no inputs are rendered

// WebCrypto exists only in secure contexts (HTTPS or localhost). Without it nothing can be sealed, so no field is shown.
const canSeal = () => typeof window !== 'undefined' && window.isSecureContext && Boolean(globalThis.crypto?.subtle)

type Phase =
  | { kind: 'reading' }
  | { kind: 'opening' }
  | { kind: 'bad_link' }
  | { kind: 'insecure' }
  | { kind: 'not_found' }
  | { kind: 'bad_template' }
  | { kind: 'closed'; state: ClosedState; afterSubmit: boolean }
  | { kind: 'rate_limited'; retryAfter: number | null }
  | { kind: 'unreachable' }
  | { kind: 'error'; message: string }
  | { kind: 'open'; link: LockboxLink; request: OpenRequest; expiresAt: unknown }
  | { kind: 'sealed'; title: string; from: string; sealedAt: unknown }

export function LockboxPage() {
  const hash = useSyncExternalStore(subscribeHash, readHash, serverHash)
  const [phase, setPhase] = useState<Phase>({ kind: 'reading' })
  const seq = useRef(0)
  // Answers to an open that started before the link changed or the page left are dropped.
  const dropPending = useCallback(() => {
    seq.current += 1
  }, [])

  const load = useCallback(async (link: LockboxLink, afterSubmit = false) => {
    const mine = ++seq.current
    setPhase({ kind: 'opening' })
    try {
      const response = await openLockbox(link.token)
      if (mine !== seq.current) return
      const state = readState(response.state)
      if (state !== 'open') {
        setPhase({ kind: 'closed', state, afterSubmit })
        return
      }
      try {
        if (typeof response.template !== 'string') throw new Error('no template')
        uuidToBytes(response.lockbox_id)
        const request = { lockboxId: response.lockbox_id, rawTemplate: response.template, template: parseTemplate(response.template) }
        setPhase({ kind: 'open', link, request, expiresAt: response.expires_at })
      } catch {
        setPhase({ kind: 'bad_template' })
      }
    } catch (error) {
      if (mine !== seq.current) return
      const outcome = classify(error)
      if (outcome.kind === 'not_found') setPhase({ kind: 'not_found' })
      else if (outcome.kind === 'closed') setPhase({ kind: 'closed', state: 'unknown', afterSubmit })
      else if (outcome.kind === 'rate_limited') setPhase({ kind: 'rate_limited', retryAfter: outcome.retryAfter })
      else if (outcome.kind === 'unconfirmed') setPhase({ kind: 'unreachable' })
      else setPhase({ kind: 'error', message: outcome.message })
    }
  }, [])

  useEffect(() => {
    if (hash === null) return
    const link = parseLockboxHash(hash)
    if (!link) {
      setPhase({ kind: 'bad_link' })
      return
    }
    if (!canSeal()) {
      setPhase({ kind: 'insecure' })
      return
    }
    let cancelled = false
    void importLockboxKey(link).then(key => {
      if (cancelled) return
      if (!key) {
        setPhase({ kind: 'bad_link' })
        return
      }
      lockboxApi.connect()
      void load(link)
    })
    return () => {
      cancelled = true
      dropPending()
      lockboxApi.close()
    }
  }, [hash, load, dropPending])

  const retry = () => {
    const link = hash ? parseLockboxHash(hash) : null
    if (link) void load(link)
  }

  return (
    <div className="flex min-h-dvh flex-col">
      <header className="glass sticky top-0 z-40 flex h-14 items-center gap-3 border-x-0 border-t-0 px-4 sm:px-6">
        {/* A plain <img>: next/image adds an inline style attribute, which this route's CSP (style-src 'self') blocks. */}
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src={Logo.src} alt="" width={28} height={28} className="size-7" />
        <div className="min-w-0 flex-1">
          <div className="truncate text-sm font-semibold text-fg">Secure request</div>
          <div className="truncate text-xs text-fg-subtle">Sealed in your browser with Vaulthalla</div>
        </div>
        {phase.kind === 'open' && phase.expiresAt ? (
          <Badge tone="neutral" className="hidden sm:inline-flex">
            <ClockIcon className="size-3" aria-hidden /> Link expires {formatDateTime(phase.expiresAt)}
          </Badge>
        ) : null}
      </header>

      <main className="mx-auto w-full max-w-xl flex-1 px-4 py-8 sm:px-6">
        {phase.kind === 'reading' || phase.kind === 'opening' ? (
          <div className="grid min-h-[50vh] place-items-center">
            <div role="status" className="flex flex-col items-center gap-3 text-sm text-fg-subtle">
              <Spinner className="size-7" />
              Opening request…
            </div>
          </div>
        ) : phase.kind === 'open' ? (
          <RequestForm
            key={phase.request.lockboxId}
            link={phase.link}
            request={phase.request}
            expiresAt={phase.expiresAt}
            onSealed={sealedAt => setPhase({ kind: 'sealed', title: phase.request.template.title, from: phase.request.template.from, sealedAt })}
            onClosed={() => void load(phase.link, true)}
          />
        ) : phase.kind === 'sealed' ? (
          <Receipt title={phase.title} from={phase.from} sealedAt={phase.sealedAt} />
        ) : (
          <StateView phase={phase} onRetry={retry} />
        )}
      </main>
    </div>
  )
}

// A full-page state with its heading focused on arrival, so a screen reader announces what happened.
const StateCard = ({
  icon: Icon,
  tone = 'neutral',
  title,
  children,
  action,
}: {
  icon: React.ComponentType<React.SVGProps<SVGSVGElement>>
  tone?: 'neutral' | 'ok' | 'warn' | 'danger'
  title: string
  children?: React.ReactNode
  action?: React.ReactNode
}) => {
  const heading = useRef<HTMLHeadingElement>(null)
  useEffect(() => heading.current?.focus(), [])
  return (
    <section className="flex flex-col items-center px-2 py-14 text-center" aria-labelledby="lockbox-state-title">
      <div
        className={cn(
          'mb-4 grid size-12 place-items-center rounded-2xl border',
          tone === 'ok' ? 'border-ok/40 bg-ok/10 text-ok'
          : tone === 'warn' ? 'border-warn/40 bg-warn/10 text-warn'
          : tone === 'danger' ? 'border-danger-line bg-danger-soft text-danger'
          : 'border-line bg-surface-2 text-accent-text',
        )}>
        <Icon className="size-5" aria-hidden />
      </div>
      <h1 id="lockbox-state-title" ref={heading} tabIndex={-1} className="text-lg font-semibold text-fg focus:outline-none">
        {title}
      </h1>
      {children ? <div className="mt-2 max-w-md space-y-2 text-sm text-fg-subtle">{children}</div> : null}
      {action ? <div className="mt-6">{action}</div> : null}
    </section>
  )
}

const ASK = 'Ask the person who sent it for a new link.'

const StateView = ({ phase, onRetry }: { phase: Exclude<Phase, { kind: 'reading' | 'opening' | 'open' | 'sealed' }>; onRetry: () => void }) => {
  const retry = (
    <Button onClick={onRetry}>
      <ArrowsRotateIcon aria-hidden /> Try again
    </Button>
  )
  switch (phase.kind) {
    case 'bad_link':
    case 'not_found':
      return (
        <StateCard icon={LinkIcon} title="This link can’t be opened">
          <p>It may be mistyped or cut short. Ask the person who sent it for the full link.</p>
        </StateCard>
      )
    case 'insecure':
      return (
        <StateCard icon={TriangleExclamationIcon} tone="warn" title="This page needs a secure connection">
          <p>Answers are sealed in your browser, which needs HTTPS. Open the link again with https:// at the start.</p>
          <p>Nothing has been sent.</p>
        </StateCard>
      )
    case 'bad_template':
      return (
        <StateCard icon={TriangleExclamationIcon} tone="warn" title="This request can’t be shown">
          <p>It isn’t in a form this page accepts, so nothing will be asked or sent. {ASK}</p>
        </StateCard>
      )
    case 'closed':
      return phase.state === 'sealed' || phase.state === 'collected' ? (
        <StateCard icon={LockIcon} title="This request was already answered">
          <p>{phase.afterSubmit ? 'If you just sent it, it arrived safely.' : 'Each link works once.'} If you still need to answer, ask for a new link.</p>
        </StateCard>
      ) : phase.state === 'revoked' ? (
        <StateCard icon={BanIcon} title="This request was withdrawn">
          <p>The person who sent it cancelled it. {ASK}</p>
        </StateCard>
      ) : phase.state === 'expired' ? (
        <StateCard icon={ClockIcon} title="This link has expired">
          <p>{ASK}</p>
        </StateCard>
      ) : (
        <StateCard icon={BanIcon} title="This request is no longer available">
          <p>It can’t be answered any more. {ASK}</p>
        </StateCard>
      )
    case 'rate_limited':
      return (
        <StateCard icon={ClockIcon} tone="warn" title="Too many attempts" action={retry}>
          <p>{phase.retryAfter ? `Wait ${phase.retryAfter} seconds, then try again.` : 'Wait a few minutes, then try again.'}</p>
        </StateCard>
      )
    case 'unreachable':
      return (
        <StateCard icon={CircleExclamationIcon} tone="warn" title="Can’t reach the server" action={retry}>
          <p>Check your connection and try again.</p>
        </StateCard>
      )
    case 'error':
      return (
        <StateCard icon={CircleExclamationIcon} tone="danger" title="This request can’t be opened" action={retry}>
          <p>{phase.message}</p>
        </StateCard>
      )
  }
}

const Receipt = ({ title, from, sealedAt }: { title: string; from: string; sealedAt: unknown }) => (
  <StateCard icon={CircleCheckIcon} tone="ok" title="Sealed and sent">
    <p className="text-fg">
      Your answer to <span className="font-medium">“{title}”</span> is sealed
      {from ? (
        <>
          {' '}
          for <span className="font-medium">{from}</span>
        </>
      ) : null}
      .
    </p>
    <p>
      {sealedAt ? <>Sealed {formatDateTime(sealedAt)}. </> : null}Only the person who made this request can open it. This link no longer
      works, and this page no longer holds what you typed. You can close it.
    </p>
  </StateCard>
)

// Inputs here hold values for other sites and services (the person asking will store them), never a login for this
// one, so the browser must not offer to save them as this site's password. Technique: no input is ever
// `type="password"`. Secret fields are text inputs masked with `-webkit-text-security: disc` (Chrome, Edge, Safari,
// and Firefox where supported): password managers and the browser's own saving key on password-type fields, so none of
// them sees a credential form or offers to save on submit. `autocomplete="off"` keeps this site's autofill
// suggestions out, inputs carry no `name`, and `spellcheck` is off so no value goes to a spelling service. Nothing
// here blocks typing, pasting, or a fill the person starts from their password manager (its menu or shortcut).
// Rejected: `autocomplete="new-password"` (Chrome offers to generate and save one), `data-1p-ignore` / `data-lpignore`
// (also blocks the fill the person asks for), `readonly` until focus (breaks fills and some screen readers).
// Where the CSS mask is unsupported the field falls back to `type="password"`, and the values are cleared before the
// fields leave the page (flushSync in submit), so a manager that reads fields as they disappear finds them empty.
const NO_SAVE = { autoComplete: 'off', autoCorrect: 'off', autoCapitalize: 'off', spellCheck: false } as const

let maskSupport: boolean | null = null
const cssMaskSupported = () =>
  (maskSupport ??= typeof CSS !== 'undefined' && typeof CSS.supports === 'function' && CSS.supports('-webkit-text-security', 'disc'))

interface ControlProps {
  id: string
  value: string
  onChange: (value: string) => void
  describedBy?: string
  invalid?: boolean
  required?: boolean
}

const SecretInput = ({ id, value, onChange, describedBy, invalid, required, label, mono }: ControlProps & { label: string; mono?: boolean }) => {
  const [shown, setShown] = useState(false)
  const cssMask = cssMaskSupported()
  return (
    <div className="relative">
      <Input
        id={id}
        type={shown || cssMask ? 'text' : 'password'}
        value={value}
        onChange={event => onChange(event.target.value)}
        aria-describedby={describedBy}
        aria-invalid={invalid || undefined}
        aria-required={required || undefined}
        className={cn('pr-11', mono && 'font-mono', !shown && cssMask && '[-webkit-text-security:disc]')}
        {...NO_SAVE}
      />
      <button
        type="button"
        aria-label={`Show ${label}`}
        aria-pressed={shown}
        aria-controls={id}
        onClick={() => setShown(s => !s)}
        className="absolute top-1/2 right-1 grid size-7 -translate-y-1/2 place-items-center rounded-control text-fg-subtle hover:bg-surface-2 hover:text-fg focus-visible:outline-2 focus-visible:outline-accent">
        {shown ? <EyeSlashIcon className="size-4" aria-hidden /> : <EyeIcon className="size-4" aria-hidden />}
      </button>
    </div>
  )
}

const FieldControl = ({ field, ...props }: ControlProps & { field: TemplateField }) => {
  switch (field.kind) {
    case 'password':
      return <SecretInput {...props} label={field.label} />
    case 'secret':
      return <SecretInput {...props} label={field.label} mono />
    case 'note':
      return (
        <Textarea
          id={props.id}
          value={props.value}
          rows={4}
          onChange={event => props.onChange(event.target.value)}
          aria-describedby={props.describedBy}
          aria-invalid={props.invalid || undefined}
          aria-required={props.required || undefined}
          {...NO_SAVE}
        />
      )
    default:
      return (
        <Input
          id={props.id}
          type="text"
          inputMode={field.kind === 'url' ? 'url' : undefined}
          value={props.value}
          onChange={event => props.onChange(event.target.value)}
          aria-describedby={props.describedBy}
          aria-invalid={props.invalid || undefined}
          aria-required={props.required || undefined}
          {...NO_SAVE}
        />
      )
  }
}

// Label, control, hint and error, with the hint and error wired to the control by aria-describedby.
const Row = ({
  id,
  label,
  hint,
  error,
  required,
  children,
}: {
  id: string
  label: string
  hint?: string
  error?: string
  required?: boolean
  children: (describedBy: string | undefined) => React.ReactNode
}) => {
  const describedBy = [hint ? `${id}-hint` : '', error ? `${id}-error` : ''].filter(Boolean).join(' ') || undefined
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>
        {label}
        {required ? (
          <span className="ml-1 text-xs font-normal text-fg-subtle">(required)</span>
        ) : null}
      </Label>
      {children(describedBy)}
      {hint ? (
        <p id={`${id}-hint`} className="text-xs text-fg-subtle">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={`${id}-error`} className="text-xs text-danger">
          {error}
        </p>
      ) : null}
    </div>
  )
}

type Banner = { tone: 'warn' | 'danger'; text: string } | null

// Extra rows carry a stable key so removing one keeps each row's own show/hide state; the key is never sealed
// (buildPayloadJson takes label and value only).
interface KeyedRow extends ExtraRow {
  key: number
}
interface FormAnswers extends Answers {
  extra: KeyedRow[]
}
const emptyForm = (): FormAnswers => ({ fields: {}, extra: [], note: '' })
let rowKey = 0

const RequestForm = ({
  link,
  request,
  expiresAt,
  onSealed,
  onClosed,
}: {
  link: LockboxLink
  request: OpenRequest
  expiresAt: unknown
  onSealed: (sealedAt: unknown) => void
  onClosed: () => void
}) => {
  const { template } = request
  const base = useId()
  const fieldId = (id: string) => `${base}-f-${id}`
  const [answers, setAnswers] = useState<FormAnswers>(emptyForm)
  const [problems, setProblems] = useState<AnswerProblem[]>([])
  const [busy, setBusy] = useState(false)
  const [banner, setBanner] = useState<Banner>(null)
  const addButton = useRef<HTMLButtonElement>(null)
  const focusExtra = useRef<number | null>(null)

  useEffect(() => {
    if (focusExtra.current === null) return
    document.getElementById(`${base}-x-${focusExtra.current}-label`)?.focus()
    focusExtra.current = null
  }, [answers.extra.length, base])

  const setField = (id: string, value: string) => setAnswers(a => ({ ...a, fields: { ...a.fields, [id]: value } }))
  const setExtra = (index: number, patch: Partial<ExtraRow>) =>
    setAnswers(a => ({ ...a, extra: a.extra.map((row, i) => (i === index ? { ...row, ...patch } : row)) }))

  const requiredMissing = (id: string) => problems.some(p => p.kind === 'required' && p.fieldId === id)
  const extraUnlabelled = (index: number) => problems.some(p => p.kind === 'extra_label' && p.index === index)
  const tooLarge = problems.some(p => p.kind === 'too_large')

  const wipe = () => flushSync(() => setAnswers(emptyForm()))

  const submit = async () => {
    const found = checkAnswers(template, answers)
    setProblems(found)
    setBanner(null)
    if (found.length) {
      const first = found[0]
      const target =
        first.kind === 'required' ? fieldId(first.fieldId)
        : first.kind === 'extra_label' ? `${base}-x-${first.index}-label`
        : null
      if (target) document.getElementById(target)?.focus()
      else setBanner({ tone: 'danger', text: 'This is too much to send in one answer. Shorten the longest entries and try again.' })
      return
    }
    setBusy(true)
    try {
      const sealedAt = await sealAndSubmit(link, request, answers)
      wipe()
      lockboxApi.close()
      onSealed(sealedAt)
    } catch (error) {
      const outcome = classify(error)
      if (outcome.kind === 'closed' || outcome.kind === 'not_found') {
        // The link closed under us (answered elsewhere, withdrawn, expired): the values can no longer go anywhere.
        wipe()
        onClosed()
      } else if (outcome.kind === 'rate_limited') {
        setBanner({
          tone: 'warn',
          text: `Too many attempts. ${outcome.retryAfter ? `Wait ${outcome.retryAfter} seconds` : 'Wait a few minutes'}, then send again. What you typed is still here.`,
        })
      } else if (outcome.kind === 'unconfirmed') {
        setBanner({
          tone: 'warn',
          text: 'We couldn’t confirm your answer arrived. Send again: if the first one got through, this page will say so.',
        })
      } else {
        setBanner({ tone: 'danger', text: `It wasn’t sent: ${outcome.message} What you typed is still here.` })
      }
    } finally {
      setBusy(false)
    }
  }

  const canAddExtra = template.allow_extra && answers.extra.length < MAX_EXTRA

  return (
    <div className="space-y-6">
      <section aria-labelledby={`${base}-title`} className="space-y-3">
        <div className="flex items-center gap-3 rounded-panel border border-accent-line bg-accent-soft px-4 py-3">
          <ShieldKeyholeIcon className="size-5 shrink-0 text-accent-text" aria-hidden />
          <div className="min-w-0">
            <p className="text-xs text-fg-subtle">Request from</p>
            <p className="truncate text-base font-semibold text-fg">{template.from || 'Someone using this Vaulthalla server'}</p>
          </div>
        </div>
        <h1 id={`${base}-title`} className="text-xl font-semibold text-balance text-fg">
          {template.title}
        </h1>
        {template.message ? <p className="text-sm whitespace-pre-line text-fg-muted">{template.message}</p> : null}
        {expiresAt ? <p className="text-xs text-fg-subtle sm:hidden">Link expires {formatDateTime(expiresAt)}</p> : null}
      </section>

      <form
        noValidate
        aria-labelledby={`${base}-title`}
        aria-busy={busy || undefined}
        className="glass space-y-5 rounded-panel p-5"
        onSubmit={event => {
          event.preventDefault()
          if (!busy) void submit()
        }}>
        {template.fields.map(field => (
          <Row
            key={field.id}
            id={fieldId(field.id)}
            label={field.label}
            hint={field.hint || undefined}
            required={field.required}
            error={requiredMissing(field.id) ? 'Fill this in to send.' : undefined}>
            {describedBy => (
              <FieldControl
                field={field}
                id={fieldId(field.id)}
                value={answers.fields[field.id] ?? ''}
                onChange={value => setField(field.id, value)}
                describedBy={describedBy}
                invalid={requiredMissing(field.id)}
                required={field.required}
              />
            )}
          </Row>
        ))}

        {template.allow_extra ? (
          <div className="space-y-4 border-t border-line pt-5">
            {answers.extra.map((row, index) => {
              const id = `${base}-x-${index}`
              return (
                <div key={row.key} role="group" aria-label={`Extra field ${index + 1}`} className="space-y-3 rounded-control border border-line p-3">
                  <div className="flex items-end gap-2">
                    <div className="min-w-0 flex-1">
                      <Row id={`${id}-label`} label="Name" error={extraUnlabelled(index) ? 'Name this field so they know what it is.' : undefined}>
                        {describedBy => (
                          <Input
                            id={`${id}-label`}
                            value={row.label}
                            maxLength={80}
                            onChange={event => setExtra(index, { label: event.target.value })}
                            aria-describedby={describedBy}
                            aria-invalid={extraUnlabelled(index) || undefined}
                            {...NO_SAVE}
                          />
                        )}
                      </Row>
                    </div>
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={`Remove extra field ${index + 1}`}
                      onClick={() => {
                        setAnswers(a => ({ ...a, extra: a.extra.filter((_, i) => i !== index) }))
                        setProblems([])
                        requestAnimationFrame(() => addButton.current?.focus())
                      }}>
                      <TrashIcon aria-hidden />
                    </Button>
                  </div>
                  <Row id={`${id}-value`} label="Value">
                    {describedBy => (
                      <SecretInput
                        id={`${id}-value`}
                        label={`value of extra field ${index + 1}`}
                        value={row.value}
                        onChange={value => setExtra(index, { value })}
                        describedBy={describedBy}
                      />
                    )}
                  </Row>
                </div>
              )
            })}
            <Button
              ref={addButton}
              variant="ghost"
              size="sm"
              disabled={!canAddExtra}
              onClick={() => {
                focusExtra.current = answers.extra.length
                setAnswers(a => ({ ...a, extra: [...a.extra, { key: ++rowKey, label: '', value: '' }] }))
              }}>
              <PlusIcon aria-hidden /> {answers.extra.length >= MAX_EXTRA ? `Up to ${MAX_EXTRA} extra fields` : 'Add another field'}
            </Button>
          </div>
        ) : null}

        {template.allow_note ? (
          <div className="border-t border-line pt-5">
            <Row id={`${base}-note`} label="Note" hint="Optional. Sealed with the rest.">
              {describedBy => (
                <Textarea
                  id={`${base}-note`}
                  value={answers.note}
                  rows={3}
                  onChange={event => setAnswers(a => ({ ...a, note: event.target.value }))}
                  aria-describedby={describedBy}
                  {...NO_SAVE}
                />
              )}
            </Row>
          </div>
        ) : null}

        {banner || tooLarge ? (
          <div
            role="alert"
            className={cn(
              'flex gap-2 rounded-control border px-3 py-2.5 text-sm',
              banner?.tone === 'warn' ? 'border-warn/40 bg-warn/10 text-warn' : 'border-danger-line bg-danger-soft text-danger',
            )}>
            <CircleExclamationIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
            <p>{banner?.text ?? 'This is too much to send in one answer. Shorten the longest entries and try again.'}</p>
          </div>
        ) : null}

        <div className="space-y-3">
          <Button type="submit" variant="primary" size="lg" className="w-full" loading={busy}>
            {busy ? null : <LockIcon aria-hidden />}
            {busy ? 'Sealing and sending…' : 'Seal and send'}
          </Button>
          <p className="text-center text-xs text-fg-subtle">
            Sealed in this browser before it leaves. The server can’t read it; only the person who asked can open it. The link works
            once.
          </p>
        </div>
      </form>
    </div>
  )
}
