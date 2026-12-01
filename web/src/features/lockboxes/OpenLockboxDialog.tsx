'use client'

import React, { useEffect, useId, useState } from 'react'
import { api } from '@/lib/session'
import { invalidate } from '@/lib/query'
import { ceremonyMessage } from '@/lib/webauthn'
import { formatDateTime } from '@/lib/format'
import { cn } from '@/util/cn'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Button } from '@/components/ui/Button'
import { Label } from '@/components/ui/Field'
import { Spinner } from '@/components/ui/Spinner'
import { InlineError } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { EyeIcon, EyeSlashIcon, KeyIcon, LockIcon, TriangleExclamationIcon } from '@/components/ui/icons'
import { base64UrlDecode } from '@/features/lockbox/link'
import { openSealed, TemplateChangedError, type OpenedLockbox, type SealedLockbox } from '@/features/lockboxes/opener'
import { parseWrap, WrapError, type Wrap, type WrapSecret } from '@/features/lockboxes/wrap'
import { evaluatePrf } from '@/features/lockboxes/prf'
import { CopyButton, SecretInput } from '@/features/lockboxes/parts'

type Phase =
  | { kind: 'loading' }
  | { kind: 'unlock'; lockbox: SealedLockbox; wrap: Wrap; sealedAt: number | null }
  | { kind: 'opened'; opened: OpenedLockbox }
  | { kind: 'changed' }
  | { kind: 'failed'; error: unknown }

// Opens a sealed console lockbox: lockbox.get (template and wrapped key) → unlock with the passkey or passphrase →
// lockbox.collect → open in this browser → show. The answer lives only in this component's state (never the query
// cache) and goes when the dialog closes; deleting it from the server is an explicit choice.
export const OpenLockboxDialog = ({
  lockboxId,
  title,
  onClose,
}: {
  lockboxId: string
  title: string
  onClose: () => void
}) => {
  const [phase, setPhase] = useState<Phase>({ kind: 'loading' })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)

  useEffect(() => {
    let live = true
    api
      .send('lockbox.get', { id: lockboxId })
      .then(({ lockbox }) => {
        if (!live) return
        if (lockbox.state !== 'sealed')
          throw new Error('There is no answer to open: the lockbox is no longer waiting to be opened.')
        if (lockbox.opener_kind !== 'console' || !lockbox.template || !lockbox.opener_wrap)
          throw new Error('This lockbox is opened somewhere else, not in this console.')
        const sealed: SealedLockbox = {
          id: lockbox.id,
          template: lockbox.template,
          opener_wrap: lockbox.opener_wrap,
          opener_key_sha256: lockbox.opener_key_sha256,
        }
        setPhase({ kind: 'unlock', lockbox: sealed, wrap: parseWrap(lockbox.opener_wrap), sealedAt: lockbox.sealed_at })
      })
      .catch(err => live && setPhase({ kind: 'failed', error: err }))
    return () => {
      live = false
    }
  }, [lockboxId])

  const close = () => {
    if (busy) return
    setPhase({ kind: 'loading' })
    onClose()
  }

  const unlock = async (lockbox: SealedLockbox, secret: WrapSecret) => {
    setBusy(true)
    setError(null)
    try {
      const opened = await openSealed(lockbox, secret, () =>
        api.send('lockbox.collect', { id: lockbox.id }).then(r => r.envelope),
      )
      setPhase({ kind: 'opened', opened })
    } catch (err) {
      if (err instanceof TemplateChangedError) setPhase({ kind: 'changed' })
      else
        setError(
          err instanceof WrapError && err.code === 'wrong_secret' ? new Error(`${err.message}. Try again.`) : err,
        )
    } finally {
      setBusy(false)
    }
  }

  const unlockWithPasskey = async (lockbox: SealedLockbox, wrap: Wrap) => {
    if (wrap.kind !== 'passkey-prf') return
    setError(null)
    const salt = base64UrlDecode(wrap.salt)
    if (!salt) return setError(new Error('The wrapped key is not readable'))
    let output: Uint8Array | null = null
    try {
      const result = await evaluatePrf({ salt, credentialId: wrap.credential_id })
      if (!result)
        return setError(
          new Error('This passkey gave no key in this browser. Try the browser you created the lockbox in.'),
        )
      output = result.output
      await unlock(lockbox, { kind: 'passkey-prf', prfOutput: output })
    } catch (ceremony) {
      setError(new Error(ceremonyMessage(ceremony)))
    } finally {
      output?.fill(0)
    }
  }

  const purge = async () => {
    setBusy(true)
    setError(null)
    try {
      await api.send('lockbox.purge', { id: lockboxId })
      void invalidate('lockbox.list')
      notify.success('Deleted from the server')
      setPhase({ kind: 'loading' })
      onClose()
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={open => !open && close()}>
      <DialogContent
        size="lg"
        title={`Open “${title}”`}
        description={
          phase.kind === 'opened' ?
            'Only this browser can see these. Save them where they belong, then choose what happens on the server.'
          : undefined
        }
        onInteractOutside={event => event.preventDefault()}
        onEscapeKeyDown={event => busy && event.preventDefault()}>
        {phase.kind === 'loading' ?
          <div className="flex justify-center py-10">
            <Spinner className="size-6" label="Loading" />
          </div>
        : phase.kind === 'failed' ?
          <div className="space-y-4">
            <InlineError error={phase.error} />
            <div className="flex justify-end">
              <Button onClick={close}>Close</Button>
            </div>
          </div>
        : phase.kind === 'changed' ?
          <div className="space-y-4" data-testid="lockbox-template-changed">
            <p
              role="alert"
              className="rounded-control border-danger-line bg-danger-soft text-danger flex gap-2 border px-3 py-2.5 text-sm">
              <TriangleExclamationIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
              <span>
                The question on the server is not the one you created, so this console won’t open the answer. Someone
                may have changed the request on the server. Cancel this lockbox and send a new one.
              </span>
            </p>
            <div className="flex justify-end">
              <Button onClick={close}>Close</Button>
            </div>
          </div>
        : phase.kind === 'unlock' ?
          <Unlock
            phase={phase}
            busy={busy}
            error={error}
            onPassphrase={passphrase => void unlock(phase.lockbox, { kind: 'passphrase', passphrase })}
            onPasskey={() => void unlockWithPasskey(phase.lockbox, phase.wrap)}
            onCancel={close}
          />
        : <Opened opened={phase.opened} busy={busy} error={error} onPurge={() => void purge()} onKeep={close} />}
      </DialogContent>
    </Dialog>
  )
}

const Unlock = ({
  phase,
  busy,
  error,
  onPassphrase,
  onPasskey,
  onCancel,
}: {
  phase: Extract<Phase, { kind: 'unlock' }>
  busy: boolean
  error: unknown
  onPassphrase: (passphrase: string) => void
  onPasskey: () => void
  onCancel: () => void
}) => {
  const id = useId()
  const [passphrase, setPassphrase] = useState('')
  const sent = phase.sealedAt ? `The answer arrived ${formatDateTime(phase.sealedAt)}. ` : ''
  if (phase.wrap.kind === 'passkey-prf')
    return (
      <div className="space-y-4">
        <p className="text-fg-subtle text-sm">
          {sent}Unlock it with the passkey you chose when you created this lockbox. It opens in this browser only.
        </p>
        <InlineError error={error} />
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onCancel} disabled={busy}>
            Cancel
          </Button>
          <Button variant="primary" onClick={onPasskey} loading={busy} autoFocus>
            <KeyIcon aria-hidden />
            Unlock with passkey
          </Button>
        </div>
      </div>
    )
  return (
    <form
      noValidate
      className="space-y-4"
      onSubmit={event => {
        event.preventDefault()
        if (passphrase) onPassphrase(passphrase)
      }}>
      <p className="text-fg-subtle text-sm">
        {sent}Type the passphrase you chose when you created this lockbox. It opens in this browser only.
      </p>
      <div className="space-y-1.5">
        <Label htmlFor={`${id}-pass`}>Passphrase</Label>
        <SecretInput
          id={`${id}-pass`}
          label="passphrase"
          value={passphrase}
          onChange={setPassphrase}
          autoFocus
          invalid={!!error}
        />
      </div>
      <InlineError error={error} />
      <div className="flex justify-end gap-2">
        <Button variant="ghost" onClick={onCancel} disabled={busy}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" loading={busy} disabled={!passphrase}>
          <LockIcon aria-hidden />
          Open
        </Button>
      </div>
    </form>
  )
}

const HIDDEN_KINDS = new Set(['password', 'secret'])

const Value = ({
  label,
  value,
  hidden: startHidden,
  multiline,
}: {
  label: string
  value: string
  hidden: boolean
  multiline?: boolean
}) => {
  const [shown, setShown] = useState(!startHidden)
  return (
    <div className="flex items-start gap-2">
      <div
        className={cn(
          'border-line text-fg min-w-0 flex-1 rounded-md border bg-black/30 px-2.5 py-1.5 font-mono text-[13px]',
          multiline ? 'break-words whitespace-pre-wrap' : 'break-all',
        )}>
        {shown ? value : <span aria-label={`${label}, hidden`}>••••••••••••</span>}
      </div>
      {startHidden ?
        <Button
          size="icon-sm"
          variant="ghost"
          aria-label={`Show ${label}`}
          aria-pressed={shown}
          onClick={() => setShown(s => !s)}>
          {shown ?
            <EyeSlashIcon aria-hidden />
          : <EyeIcon aria-hidden />}
        </Button>
      : null}
      <CopyButton text={value} label={label} size="sm" variant="ghost" />
    </div>
  )
}

const Opened = ({
  opened,
  busy,
  error,
  onPurge,
  onKeep,
}: {
  opened: OpenedLockbox
  busy: boolean
  error: unknown
  onPurge: () => void
  onKeep: () => void
}) => (
  <div className="space-y-5" data-testid="lockbox-opened">
    {opened.answers.length ?
      <dl className="space-y-3">
        {opened.answers.map(answer => (
          <div key={answer.id} className="space-y-1">
            <dt className="text-fg-muted text-[13px] font-medium">{answer.label}</dt>
            <dd>
              <Value
                label={answer.label}
                value={answer.value}
                hidden={HIDDEN_KINDS.has(answer.kind)}
                multiline={answer.kind === 'note'}
              />
            </dd>
          </div>
        ))}
      </dl>
    : <p className="text-fg-subtle text-sm">No fields were filled in.</p>}
    {opened.skipped.length ?
      <p className="text-fg-subtle text-xs">Left empty: {opened.skipped.join(', ')}.</p>
    : null}
    {opened.extra.length ?
      <section aria-labelledby="lockbox-extra" className="space-y-3">
        <h3 id="lockbox-extra" className="text-fg text-sm font-medium">
          Also sent
        </h3>
        <dl className="space-y-3">
          {opened.extra.map((row, index) => (
            <div key={index} className="space-y-1">
              <dt className="text-fg-muted text-[13px] font-medium">{row.label || 'Untitled'}</dt>
              <dd>
                <Value label={row.label || `extra field ${index + 1}`} value={row.value} hidden />
              </dd>
            </div>
          ))}
        </dl>
      </section>
    : null}
    {opened.note ?
      <section aria-labelledby="lockbox-note" className="space-y-1">
        <h3 id="lockbox-note" className="text-fg text-sm font-medium">
          Note
        </h3>
        <Value label="note" value={opened.note} hidden={false} multiline />
      </section>
    : null}
    <InlineError error={error} />
    <div className="border-line flex flex-wrap justify-end gap-2 border-t pt-4">
      <Button variant="ghost" onClick={onKeep} disabled={busy}>
        Keep on the server for now
      </Button>
      <Button variant="primary" onClick={onPurge} loading={busy}>
        I’ve saved these: delete from the server
      </Button>
    </div>
  </div>
)
