'use client'

import React, { useEffect, useId, useMemo, useRef, useState } from 'react'
import { api } from '@/lib/session'
import { invalidate, useWs } from '@/lib/query'
import { formatDateTime } from '@/lib/format'
import { ceremonyMessage } from '@/lib/webauthn'
import { cn } from '@/util/cn'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Button } from '@/components/ui/Button'
import { Field, Input, Label, Select, Textarea } from '@/components/ui/Field'
import { Checkbox, SwitchRow } from '@/components/ui/Choice'
import { StatusLine } from '@/components/ui/Notice'
import { InlineError } from '@/components/ui/State'
import {
  ChevronDownIcon,
  CircleInfoIcon,
  KeyIcon,
  LinkIcon,
  LockIcon,
  PlusIcon,
  TrashIcon,
  TriangleExclamationIcon,
} from '@/components/ui/icons'
import { useLockboxAccess } from '@/features/lockboxes/access'
import {
  KIND_OPTIONS,
  LIMITS,
  PRESETS,
  applyPreset,
  buildTemplate,
  draftProblems,
  emptyDraft,
  hasProblems,
  moveField,
  newField,
  type Draft,
  type DraftField,
  type DraftProblems,
} from '@/features/lockboxes/draft'
import { DEFAULT_EXPIRY_DAYS, EXPIRY_DAYS, clientMessage, expiryLabel, lockboxLink } from '@/features/lockboxes/model'
import {
  createOpener,
  generatePassphrase,
  passphraseProblem,
  randomBytes,
  SALT_LENGTH,
  type WrapMethod,
} from '@/features/lockboxes/wrap'
import { evaluatePrf, prfSupport } from '@/features/lockboxes/prf'
import { CopyButton, SecretInput } from '@/features/lockboxes/parts'
import type { FieldKind } from '@/features/lockbox/template'

type Step = 'compose' | 'protect' | 'done'
type Protect = 'passkey' | 'passphrase'

interface Created {
  link: string
  message: string
  expiresAt: number
}

export const CreateLockboxDialog = ({ initial, onClose }: { initial?: Draft; onClose: () => void }) => {
  const access = useLockboxAccess()
  const [step, setStep] = useState<Step>('compose')
  const [draft, setDraft] = useState<Draft>(() => initial ?? emptyDraft(access.userName))
  const [days, setDays] = useState<number>(DEFAULT_EXPIRY_DAYS)
  const [problems, setProblems] = useState<DraftProblems>({ field: {} })
  const [created, setCreated] = useState<Created | null>(null)
  const [busy, setBusy] = useState(false)

  const next = () => {
    const found = draftProblems(draft)
    setProblems(found)
    if (!hasProblems(found)) setStep('protect')
  }

  const close = () => {
    if (busy) return
    onClose()
  }

  return (
    <Dialog open onOpenChange={open => !open && close()}>
      <DialogContent
        size="lg"
        title={step === 'done' ? 'Send this link' : 'New lockbox'}
        description={
          step === 'compose' ?
            'Ask someone for passwords or keys. They get a one-time link; what they send is sealed in their browser.'
          : step === 'protect' ?
            'Choose how you will unlock the answer. Only this choice can open it.'
          : undefined
        }
        onInteractOutside={event => (busy || step !== 'compose') && event.preventDefault()}
        // The link is shown once: only Done or the close button leave that step, never a stray Escape.
        onEscapeKeyDown={event => (busy || step === 'done') && event.preventDefault()}>
        {step === 'compose' ?
          <Compose
            draft={draft}
            setDraft={setDraft}
            days={days}
            setDays={setDays}
            problems={problems}
            onCancel={close}
            onNext={next}
          />
        : step === 'protect' ?
          <ProtectStep
            draft={draft}
            days={days}
            busy={busy}
            setBusy={setBusy}
            onBack={() => setStep('compose')}
            onCreated={result => {
              setCreated(result)
              setStep('done')
            }}
          />
        : created ?
          <Done created={created} onClose={onClose} />
        : null}
      </DialogContent>
    </Dialog>
  )
}

// ---------------------------------------------------------------------------------------------------------- compose

const Compose = ({
  draft,
  setDraft,
  days,
  setDays,
  problems,
  onCancel,
  onNext,
}: {
  draft: Draft
  setDraft: React.Dispatch<React.SetStateAction<Draft>>
  days: number
  setDays: (days: number) => void
  problems: DraftProblems
  onCancel: () => void
  onNext: () => void
}) => {
  const id = useId()
  const addRef = useRef<HTMLButtonElement>(null)
  const set = <K extends keyof Draft>(key: K, value: Draft[K]) => setDraft(d => ({ ...d, [key]: value }))
  const setField = (key: string, patch: Partial<DraftField>) =>
    setDraft(d => ({ ...d, fields: d.fields.map(f => (f.key === key ? { ...f, ...patch } : f)) }))
  const full = draft.fields.length >= LIMITS.fields

  return (
    <form
      noValidate
      className="space-y-5"
      onSubmit={event => {
        event.preventDefault()
        onNext()
      }}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field
          label="Title"
          htmlFor={`${id}-title`}
          required
          error={problems.title}
          hint="What you are asking for, e.g. “Staging admin login”">
          <Input
            id={`${id}-title`}
            value={draft.title}
            maxLength={LIMITS.title}
            onChange={e => set('title', e.target.value)}
            aria-invalid={!!problems.title || undefined}
          />
        </Field>
        <Field label="From" htmlFor={`${id}-from`} error={problems.from} hint="Who they will see is asking">
          <Input
            id={`${id}-from`}
            value={draft.from}
            maxLength={LIMITS.from}
            onChange={e => set('from', e.target.value)}
          />
        </Field>
      </div>
      <Field
        label="Message"
        htmlFor={`${id}-message`}
        error={problems.message}
        hint="Optional. Shown above the fields.">
        <Textarea
          id={`${id}-message`}
          value={draft.message}
          maxLength={LIMITS.message}
          rows={3}
          onChange={e => set('message', e.target.value)}
        />
      </Field>

      <fieldset className="space-y-3">
        <legend className="text-fg-muted text-[13px] font-medium">What should they send?</legend>
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Add a preset">
          <span className="text-fg-subtle mr-1 text-xs">Presets:</span>
          {PRESETS.map(preset => (
            <Button
              key={preset.id}
              size="sm"
              variant="ghost"
              disabled={full}
              onClick={() => setDraft(d => applyPreset(d, preset))}>
              {preset.label}
            </Button>
          ))}
        </div>
        {problems.fields ?
          <StatusLine tone="danger" role="alert" className="text-xs">
            {problems.fields}
          </StatusLine>
        : null}
        <ol className="space-y-2.5">
          {draft.fields.map((field, index) => (
            <FieldRow
              key={field.key}
              field={field}
              index={index}
              count={draft.fields.length}
              problem={problems.field[field.key]}
              onChange={patch => setField(field.key, patch)}
              onMove={delta => setDraft(d => ({ ...d, fields: moveField(d.fields, index, delta) }))}
              onRemove={() => {
                setDraft(d => ({ ...d, fields: d.fields.filter(f => f.key !== field.key) }))
                addRef.current?.focus()
              }}
            />
          ))}
        </ol>
        <Button
          ref={addRef}
          size="sm"
          disabled={full}
          onClick={() => setDraft(d => ({ ...d, fields: [...d.fields, newField()] }))}>
          <PlusIcon aria-hidden />
          Add field
        </Button>
      </fieldset>

      <div className="grid gap-2 sm:grid-cols-2">
        <SwitchRow
          id={`${id}-extra`}
          label="Let them add fields"
          hint="For things you didn’t think to ask for"
          checked={draft.allowExtra}
          onCheckedChange={v => set('allowExtra', v)}
        />
        <SwitchRow
          id={`${id}-note`}
          label="Let them add a note"
          hint="A free-text note with the answer"
          checked={draft.allowNote}
          onCheckedChange={v => set('allowNote', v)}
        />
      </div>

      <Field
        label="Link expires after"
        htmlFor={`${id}-expiry`}
        hint="If the server allows less, it will say so when you create the link."
        className="sm:max-w-xs">
        <Select id={`${id}-expiry`} value={days} onChange={e => setDays(Number(e.target.value))}>
          {EXPIRY_DAYS.map(d => (
            <option key={d} value={d}>
              {expiryLabel(d)}
            </option>
          ))}
        </Select>
      </Field>

      {problems.size ?
        <InlineError error={new Error(problems.size)} />
      : null}
      <div className="flex justify-end gap-2">
        <Button variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" variant="primary">
          Next
        </Button>
      </div>
    </form>
  )
}

const FieldRow = ({
  field,
  index,
  count,
  problem,
  onChange,
  onMove,
  onRemove,
}: {
  field: DraftField
  index: number
  count: number
  problem?: { label?: string; hint?: string }
  onChange: (patch: Partial<DraftField>) => void
  onMove: (delta: -1 | 1) => void
  onRemove: () => void
}) => {
  const id = useId()
  const name = field.label.trim() || `field ${index + 1}`
  return (
    <li className="rounded-card border-line bg-surface-1 border p-3" aria-label={`Field ${index + 1} of ${count}`}>
      <div className="grid gap-3 sm:grid-cols-[1fr_13rem]">
        <Field label="Label" htmlFor={`${id}-label`} required error={problem?.label}>
          <Input
            id={`${id}-label`}
            value={field.label}
            maxLength={LIMITS.label}
            onChange={e => onChange({ label: e.target.value })}
            aria-invalid={!!problem?.label || undefined}
          />
        </Field>
        <Field label="Kind" htmlFor={`${id}-kind`}>
          <Select id={`${id}-kind`} value={field.kind} onChange={e => onChange({ kind: e.target.value as FieldKind })}>
            {KIND_OPTIONS.map(option => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </Select>
        </Field>
      </div>
      <div className="mt-3 flex flex-wrap items-end gap-3">
        <Field label="Hint" htmlFor={`${id}-hint`} error={problem?.hint} className="min-w-48 flex-1">
          <Input
            id={`${id}-hint`}
            value={field.hint}
            maxLength={LIMITS.hint}
            placeholder="Optional"
            onChange={e => onChange({ hint: e.target.value })}
          />
        </Field>
        <div className="flex h-9 items-center gap-2">
          <Checkbox id={`${id}-required`} checked={field.required} onCheckedChange={v => onChange({ required: v })} />
          <Label htmlFor={`${id}-required`}>Required</Label>
        </div>
        <div className="flex items-center gap-0.5">
          <Button
            size="icon-sm"
            variant="ghost"
            aria-label={`Move ${name} up`}
            disabled={index === 0}
            onClick={() => onMove(-1)}>
            <ChevronDownIcon aria-hidden className="rotate-180" />
          </Button>
          <Button
            size="icon-sm"
            variant="ghost"
            aria-label={`Move ${name} down`}
            disabled={index === count - 1}
            onClick={() => onMove(1)}>
            <ChevronDownIcon aria-hidden />
          </Button>
          <Button
            size="icon-sm"
            variant="ghost"
            aria-label={`Remove ${name}`}
            disabled={count === 1}
            onClick={onRemove}>
            <TrashIcon aria-hidden />
          </Button>
        </div>
      </div>
    </li>
  )
}

// ---------------------------------------------------------------------------------------------------------- protect

const ProtectStep = ({
  draft,
  days,
  busy,
  setBusy,
  onBack,
  onCreated,
}: {
  draft: Draft
  days: number
  busy: boolean
  setBusy: (busy: boolean) => void
  onBack: () => void
  onCreated: (created: Created) => void
}) => {
  const id = useId()
  const mfa = useWs('auth.mfa.status', null, { staleTime: 60_000, retry: false })
  const devices = useWs('device.list', {}, { staleTime: 60_000, retry: false })
  const [support, setSupport] = useState<boolean | null>(null)
  const [passkeyFailed, setPasskeyFailed] = useState(false)
  const [choice, setChoice] = useState<Protect | null>(null)
  const [passphrase, setPassphrase] = useState('')
  const [again, setAgain] = useState('')
  const [generated, setGenerated] = useState(false)
  const [shown, setShown] = useState(false)
  const [saved, setSaved] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [tried, setTried] = useState(false)

  useEffect(() => {
    let live = true
    void prfSupport().then(s => live && setSupport(s))
    return () => {
      live = false
    }
  }, [])

  const hasPasskey = (mfa.data?.factors ?? []).some(f => f.kind === 'webauthn' && !f.suspended && f.allowed !== false)
  const passkeyOffered = hasPasskey && support !== false && !passkeyFailed
  const protect: Protect = choice ?? (passkeyOffered ? 'passkey' : 'passphrase')
  const pairedDevices = (devices.data?.devices ?? []).filter(d => !d.revoked && d.paired_via !== 'relay')

  const passProblem = passphraseProblem(passphrase)
  const mismatch = !generated && again !== passphrase
  const passphraseReady = !passProblem && !mismatch && saved

  // Values entered here leave with the dialog; clear them as soon as the link exists, too.
  const forgetSecrets = () => {
    setPassphrase('')
    setAgain('')
  }

  const create = async () => {
    setTried(true)
    setError(null)
    if (protect === 'passphrase' && !passphraseReady) return
    setBusy(true)
    let prfOutput: Uint8Array | null = null
    try {
      const template = buildTemplate(draft)
      let method: WrapMethod
      if (protect === 'passkey') {
        const salt = randomBytes(SALT_LENGTH)
        let result: Awaited<ReturnType<typeof evaluatePrf>>
        try {
          result = await evaluatePrf({ salt })
        } catch (ceremony) {
          setError(new Error(ceremonyMessage(ceremony)))
          return
        }
        if (!result) {
          setPasskeyFailed(true)
          setChoice('passphrase')
          setError(new Error('That passkey can’t protect a lockbox in this browser. Use a passphrase instead.'))
          return
        }
        prfOutput = result.output
        method = { kind: 'passkey-prf', credentialId: result.credentialId, salt, prfOutput }
      } else {
        method = { kind: 'passphrase', passphrase }
      }
      const opener = await createOpener(template, method)
      const res = await api.send('lockbox.create', {
        template,
        opener: { kind: 'console', key_sha256: opener.keySha256, wrap: opener.wrap },
        expires_in_seconds: days * 86_400,
      })
      const link = lockboxLink(window.location.origin, res.public_url_path, opener.publicKey)
      forgetSecrets()
      void invalidate('lockbox.list')
      onCreated({
        link,
        expiresAt: res.lockbox.expires_at,
        message: clientMessage({
          link,
          title: draft.title,
          from: draft.from,
          expires: formatDateTime(res.lockbox.expires_at),
        }),
      })
    } catch (err) {
      setError(err)
    } finally {
      prfOutput?.fill(0)
      setBusy(false)
    }
  }

  const generate = () => {
    setPassphrase(generatePassphrase())
    setAgain('')
    setGenerated(true)
    setShown(true)
  }

  return (
    <form
      noValidate
      className="space-y-5"
      onSubmit={event => {
        event.preventDefault()
        void create()
      }}>
      {pairedDevices.length ?
        <p
          className="rounded-control border-info-line bg-info-soft text-info flex gap-2 border px-3 py-2 text-sm"
          data-testid="lockbox-desktop-hint">
          <CircleInfoIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
          <span>
            You have Vaulthalla Desktop paired. Creating the lockbox there is the stronger route: its key stays on your
            Mac, and opening the answer never depends on this web page.
          </span>
        </p>
      : null}

      {passkeyOffered ?
        <fieldset>
          <legend className="text-fg-muted mb-2 text-[13px] font-medium">Unlock it with</legend>
          <div className="grid gap-2 sm:grid-cols-2" role="radiogroup" aria-label="Unlock it with">
            <ChoiceCard
              active={protect === 'passkey'}
              icon={KeyIcon}
              title="Your passkey"
              text="The passkey you sign in with. Nothing to remember."
              onSelect={() => setChoice('passkey')}
            />
            <ChoiceCard
              active={protect === 'passphrase'}
              icon={LockIcon}
              title="A passphrase"
              text="You type it when you open the answer."
              onSelect={() => setChoice('passphrase')}
            />
          </div>
        </fieldset>
      : hasPasskey && (support === false || passkeyFailed) ?
        <p className="text-fg-subtle text-sm">
          Your passkey can’t protect a lockbox in this browser, so use a passphrase.
        </p>
      : null}

      {protect === 'passkey' ?
        <p className="text-fg-subtle text-sm">
          When you create the link, your browser asks for your passkey. Use the same passkey to open the answer later.
        </p>
      : <div className="space-y-4">
          <div className="space-y-1.5">
            <div className="flex items-end justify-between gap-2">
              <Label htmlFor={`${id}-pass`}>Passphrase</Label>
              <Button size="sm" variant="link" onClick={generate}>
                Generate one
              </Button>
            </div>
            <SecretInput
              id={`${id}-pass`}
              label="passphrase"
              value={passphrase}
              shown={shown}
              onShownChange={setShown}
              onChange={value => {
                setPassphrase(value)
                setGenerated(false)
              }}
              describedBy={`${id}-pass-hint`}
              invalid={tried && !!passProblem}
            />
            <p
              id={`${id}-pass-hint`}
              className={cn('text-xs', tried && passProblem ? 'text-danger' : 'text-fg-subtle')}
              role={tried && passProblem ? 'alert' : undefined}>
              {tried && passProblem ? passProblem : 'At least 12 characters.'}
            </p>
            {generated && passphrase ?
              <div className="flex justify-end">
                <CopyButton text={passphrase} label="passphrase" variant="ghost">
                  Copy passphrase
                </CopyButton>
              </div>
            : null}
          </div>
          {!generated ?
            <Field
              label="Type it again"
              htmlFor={`${id}-again`}
              error={tried && mismatch ? 'The two passphrases differ.' : undefined}>
              <SecretInput
                id={`${id}-again`}
                label="passphrase again"
                value={again}
                onChange={setAgain}
                shown={shown}
                onShownChange={setShown}
                invalid={tried && mismatch}
              />
            </Field>
          : null}
          <div className="rounded-control border-warn-line bg-warn-soft text-warn border px-3 py-2.5 text-sm">
            <p className="flex gap-2">
              <TriangleExclamationIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
              <span>
                Nobody can recover this passphrase, not even an administrator. Without it the answer can’t be opened.
              </span>
            </p>
            <div className="text-fg mt-2 flex items-center gap-2">
              <Checkbox
                id={`${id}-saved`}
                checked={saved}
                onCheckedChange={setSaved}
                aria-invalid={(tried && !saved) || undefined}
              />
              <Label htmlFor={`${id}-saved`} className="text-fg">
                I’ve saved it somewhere safe
              </Label>
            </div>
          </div>
        </div>
      }

      <p className="text-fg-subtle text-xs">
        The key that opens the answer is made in this browser and locked before it reaches the server. The server can’t
        open it.
      </p>

      <InlineError error={error} />
      <div className="flex justify-end gap-2">
        <Button variant="ghost" onClick={onBack} disabled={busy}>
          Back
        </Button>
        <Button
          type="submit"
          variant="primary"
          loading={busy}
          disabled={protect === 'passphrase' && tried && !passphraseReady}>
          <LinkIcon aria-hidden />
          Create link
        </Button>
      </div>
    </form>
  )
}

const ChoiceCard = ({
  active,
  icon: Icon,
  title,
  text,
  onSelect,
}: {
  active: boolean
  icon: React.ComponentType<React.SVGProps<SVGSVGElement>>
  title: string
  text: string
  onSelect: () => void
}) => (
  <button
    type="button"
    role="radio"
    aria-checked={active}
    onClick={onSelect}
    className={cn(
      'rounded-card border-line bg-surface-1 hover:border-line-strong flex flex-col items-start gap-1.5 border p-3 text-left transition-colors',
      active && 'border-accent-line bg-accent-soft hover:border-accent-line',
    )}>
    <Icon className={cn('text-fg-subtle size-4', active && 'text-accent-text')} aria-hidden />
    <span className="text-fg text-sm font-medium">{title}</span>
    <span className="text-fg-subtle text-xs leading-snug">{text}</span>
  </button>
)

// ---------------------------------------------------------------------------------------------------------- done

const Done = ({ created, onClose }: { created: Created; onClose: () => void }) => {
  const id = useId()
  const lines = useMemo(() => created.message.split('\n').length + 1, [created.message])
  return (
    <div className="space-y-5" data-testid="lockbox-created">
      <div className="rounded-card border-accent-line bg-accent-soft border p-3.5">
        <div className="text-fg mb-2 flex items-center gap-2 text-sm font-medium">
          <LinkIcon className="text-accent-text size-4" aria-hidden />
          Link ready. Copy it now.
        </div>
        <div className="flex items-center gap-2">
          <code
            data-testid="lockbox-link"
            className="border-line text-fg min-w-0 flex-1 truncate rounded-md border bg-black/40 px-2.5 py-2 font-mono text-xs"
            title={created.link}>
            {created.link}
          </code>
          <CopyButton text={created.link} label="link" variant="primary">
            Copy
          </CopyButton>
        </div>
        <p className="text-fg-subtle mt-2 text-xs">
          This is the only time the link is shown. It works once, until {formatDateTime(created.expiresAt)}. If you lose
          it, cancel this lockbox and send a new one.
        </p>
      </div>
      <div className="space-y-1.5">
        <div className="flex items-end justify-between gap-2">
          <Label htmlFor={`${id}-message`}>A message you can send with it</Label>
          <CopyButton text={created.message} label="message" variant="ghost">
            Copy message
          </CopyButton>
        </div>
        <Textarea
          id={`${id}-message`}
          readOnly
          value={created.message}
          rows={Math.min(lines, 9)}
          className="text-[13px]"
        />
      </div>
      <div className="flex justify-end">
        <Button variant="primary" onClick={onClose}>
          Done
        </Button>
      </div>
    </div>
  )
}
