'use client'

import React, { useCallback, useEffect, useRef, useState } from 'react'
import { usePathname, useRouter } from 'next/navigation'
import { api } from '@/lib/session'
import { invalidate } from '@/lib/query'
import { useStepUp } from '@/lib/stepUp'
import { isWsError } from '@/lib/ws/errors'
import {
  assertionToJson,
  ceremonyMessage,
  requestOptionsFromJson,
  webauthnSupported,
  type CredentialLike,
  type RequestOptionsJson,
} from '@/lib/webauthn'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Field, Input } from '@/components/ui/Field'
import { InlineError } from '@/components/ui/State'
import { notify } from '@/components/ui/Toast'
import { KeyIcon } from '@/components/ui/icons'
import { PASSKEY_HINT, PASSKEY_LABEL } from '@/models/mfa'
import {
  identityOpensVault,
  identityPausedText,
  readStepUp,
  stepUpAction,
  stepUpWindowText,
  type StepUpMethod,
} from '@/models/stepUp'

interface Ceremony {
  id: string
  methods: StepUpMethod[]
  publicKey: RequestOptionsJson | null
  at: number
}

// The Step-up dialog (#359): a command answered step_up_required; the person confirms with a passkey, the password and
// an authenticator code, or (an account without MFA, lower-risk changes only) the password; the command is then resent.
// Everything that matters is decided by the server: this only collects the answer.
//
// An identity check (a protected vault, design/core/identity-gates.md) is the same ceremony with the vault's id. Five
// wrong answers pause it (the wait is shown); nothing here ever signs anyone out. Dismissing it (Cancel, closing the
// dialog, or navigating away) tells the server (auth.stepup.cancel, audited) and, when it was opening a vault, goes
// back to the previous page with a quiet notice.
export const StepUpDialog = () => {
  const prompt = useStepUp(s => s.prompt)
  const router = useRouter()
  const pathname = usePathname()
  const openedAt = useRef(pathname)
  const settled = useRef(false)
  const [ceremony, setCeremony] = useState<Ceremony | null>(null)
  const [unavailable, setUnavailable] = useState<string | null>(null)
  const [busy, setBusy] = useState<null | 'begin' | 'webauthn' | 'password'>('begin')
  const [error, setError] = useState<unknown>(null)
  const [attempts, setAttempts] = useState<number | null>(null)
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')

  // Parsed once per prompt (the refusal's data is checked here, not trusted).
  const [request] = useState(() => (prompt ? readStepUp(prompt.error.code, prompt.error.data) : null))
  const identity = request?.family === 'identity'
  const opensVault = identity && identityOpensVault(prompt?.command)

  // Resolves the prompt once. An identity check that wasn't passed is reported as dismissed (it never signs anyone
  // out), and one that was opening a vault returns to where the person came from unless they already left.
  const settle = useCallback(
    (granted: boolean, leave = true) => {
      if (!prompt || settled.current) return
      settled.current = true
      prompt.resolve(granted)
      if (!identity) return
      if (granted) {
        void invalidate('auth.identity.status', 'storage.vault.list', 'storage.vault.get')
        return
      }
      void api.send('auth.stepup.cancel', { family: 'identity', vault_id: request?.vault_id ?? null }).catch(() => undefined)
      if (!opensVault || !leave) return
      if (window.history.length > 1) router.back()
      else router.push('/vaults')
      notify.info('The vault stays locked', 'You are still signed in. Open it again to confirm it’s you.')
    },
    [prompt, identity, opensVault, request, router],
  )

  // Navigating away (the back button) dismisses an identity check.
  useEffect(() => {
    if (identity && pathname !== openedAt.current) settle(false, false)
  }, [identity, pathname, settle])

  const paused = (err: unknown) => {
    if (!isWsError(err) || err.code !== 'identity_check_paused') return false
    const wait = typeof err.data?.retry_after_seconds === 'number' ? err.data.retry_after_seconds : 900
    setUnavailable(identityPausedText(wait))
    return true
  }

  const begin = useCallback(async (): Promise<Ceremony | null> => {
    if (!request) return null
    setBusy('begin')
    try {
      const answer = await api.send('auth.stepup.begin', {
        family: request.family,
        target: request.target,
        ...(request.vault_id ? { vault_id: request.vault_id } : {}),
      })
      const next: Ceremony = {
        id: answer.stepup_id,
        methods: answer.methods.filter((m): m is StepUpMethod => m === 'webauthn' || m === 'password_totp' || m === 'password'),
        publicKey: (answer.webauthn?.publicKey as RequestOptionsJson | undefined) ?? null,
        at: Date.now(),
      }
      setCeremony(next)
      return next
    } catch (err) {
      if (isWsError(err) && err.code === 'step_up_unavailable') setUnavailable(err.message)
      else if (!paused(err)) setError(err)
      return null
    } finally {
      setBusy(null)
    }
  }, [request])

  useEffect(() => {
    if (prompt && !request) {
      prompt.resolve(false)
      return
    }
    if (request?.paused_for) {
      setUnavailable(identityPausedText(request.paused_for))
      setBusy(null)
      return
    }
    if (request && request.methods.length === 0) {
      setUnavailable('This change can’t be confirmed from here. Add a passkey or an authenticator app in Account › Security, or do it in the web console.')
      setBusy(null)
      return
    }
    void begin()
  }, [prompt, request, begin])

  if (!prompt || !request) return null

  // The ceremony is good for 120 s; a fresh one is not an attempt.
  const live = async (): Promise<Ceremony | null> => (ceremony && Date.now() - ceremony.at < 100_000 ? ceremony : begin())

  const finish = async (body: Record<string, unknown>) => {
    const c = await live()
    if (!c) return
    try {
      await api.send('auth.stepup.finish', { stepup_id: c.id, ...body } as never)
      settle(true)
    } catch (err) {
      setCeremony(null)
      if (paused(err)) return
      if (isWsError(err) && err.code === 'step_up_failed') {
        const left = typeof err.data?.attempts_remaining === 'number' ? err.data.attempts_remaining : null
        setAttempts(left)
        if (left === 0) {
          setError(err)
          setUnavailable('Too many failed attempts: this session was signed out.')
          return
        }
      }
      setError(err)
      void begin()
    }
  }

  const usePasskey = async () => {
    setBusy('webauthn')
    setError(null)
    try {
      const c = await live()
      if (!c?.publicKey) throw new Error('No passkey can be used for this account here.')
      let credential: CredentialLike
      try {
        const got = await navigator.credentials.get({ publicKey: requestOptionsFromJson(c.publicKey) as PublicKeyCredentialRequestOptions })
        if (!got) throw new Error('No passkey was used.')
        credential = got as unknown as CredentialLike
      } catch (ceremonyError) {
        throw new Error(ceremonyMessage(ceremonyError))
      }
      await finish({ method: 'webauthn', credential: assertionToJson(credential) })
    } catch (err) {
      setError(err)
    } finally {
      setBusy(null)
    }
  }

  const methods = ceremony?.methods ?? []
  const passkey = methods.includes('webauthn') && !!ceremony?.publicKey && webauthnSupported()
  const withCode = methods.includes('password_totp')
  const passwordOnly = !withCode && methods.includes('password')

  const submitPassword = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!password || (withCode && !code.trim())) return
    setBusy('password')
    setError(null)
    try {
      await finish(withCode ? { method: 'password_totp', password, code: code.trim() } : { method: 'password', password })
    } finally {
      setPassword('')
      setCode('')
      setBusy(null)
    }
  }

  return (
    <Dialog open onOpenChange={open => !open && settle(false)}>
      <DialogContent
        size="sm"
        title="Confirm it’s you"
        description={`${stepUpAction(request, prompt.command)}. ${stepUpWindowText(request)}`}
        data-testid="stepup-dialog">
        {unavailable ? (
          <div className="space-y-3">
            <p className="text-sm text-fg-muted" data-testid="stepup-unavailable">
              {unavailable}
            </p>
            <Button variant="secondary" className="w-full" onClick={() => settle(false)}>
              Close
            </Button>
          </div>
        ) : (
          <div className="space-y-4">
            {passkey ? (
              <div className="space-y-2">
                <Button variant="primary" size="lg" className="w-full" onClick={usePasskey} loading={busy === 'webauthn'} disabled={busy === 'begin'} data-testid="stepup-use-passkey">
                  <KeyIcon aria-hidden />
                  Use {PASSKEY_LABEL.toLowerCase()}
                </Button>
                <p className="text-center text-xs text-fg-subtle">{PASSKEY_HINT}.</p>
              </div>
            ) : null}
            {withCode || passwordOnly ? (
              <form onSubmit={submitPassword} className="space-y-3" noValidate>
                <Field label="Password" htmlFor="stepup-password">
                  <Input
                    id="stepup-password"
                    type="password"
                    autoComplete="current-password"
                    autoFocus={!passkey}
                    value={password}
                    onChange={e => setPassword(e.target.value)}
                    data-testid="stepup-password"
                  />
                </Field>
                {withCode ? (
                  <Field label="Code from your authenticator app" htmlFor="stepup-code">
                    <Input
                      id="stepup-code"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      maxLength={7}
                      value={code}
                      onChange={e => setCode(e.target.value)}
                      data-testid="stepup-code"
                    />
                  </Field>
                ) : null}
                <Button type="submit" variant={passkey ? 'secondary' : 'primary'} className="w-full" loading={busy === 'password'} disabled={busy === 'begin'} data-testid="stepup-submit">
                  Confirm
                </Button>
              </form>
            ) : null}
            <InlineError error={error} />
            {error && attempts !== null && attempts > 0 ? (
              <p className="text-xs text-fg-subtle">{attempts === 1 ? '1 attempt left' : `${attempts} attempts left`}.</p>
            ) : null}
            <div className="flex justify-end border-t border-line pt-3">
              <Button variant="ghost" size="sm" onClick={() => settle(false)} data-testid="stepup-cancel">
                Cancel
              </Button>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}
