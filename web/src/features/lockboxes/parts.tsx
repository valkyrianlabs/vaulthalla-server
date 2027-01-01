'use client'

import React, { useState } from 'react'
import { cn } from '@/util/cn'
import { Input } from '@/components/ui/Field'
import { EyeIcon, EyeSlashIcon } from '@/components/ui/icons'

// Passphrases and opened values are never this site's login, so no input is `type="password"` where the browser can
// mask a text input instead (the public page's technique, features/lockbox/LockboxPage.tsx): password managers would
// otherwise offer to save a passphrase over the account's own password. Inputs carry no `name` and no autofill.
export const NO_SAVE = { autoComplete: 'off', autoCorrect: 'off', autoCapitalize: 'off', spellCheck: false } as const

let maskSupport: boolean | null = null
export const cssMaskSupported = () =>
  (maskSupport ??=
    typeof CSS !== 'undefined' && typeof CSS.supports === 'function' && CSS.supports('-webkit-text-security', 'disc'))

export const SecretInput = ({
  id,
  value,
  onChange,
  label,
  shown: shownProp,
  onShownChange,
  describedBy,
  invalid,
  autoFocus,
}: {
  id: string
  value: string
  onChange: (value: string) => void
  label: string
  shown?: boolean
  onShownChange?: (shown: boolean) => void
  describedBy?: string
  invalid?: boolean
  autoFocus?: boolean
}) => {
  const [shownState, setShownState] = useState(false)
  const shown = shownProp ?? shownState
  const setShown = (next: boolean) => (onShownChange ? onShownChange(next) : setShownState(next))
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
        autoFocus={autoFocus}
        className={cn('pr-11 font-mono', !shown && cssMask && '[-webkit-text-security:disc]')}
        {...NO_SAVE}
      />
      <button
        type="button"
        aria-label={`Show ${label}`}
        aria-pressed={shown}
        aria-controls={id}
        onClick={() => setShown(!shown)}
        className="rounded-control text-fg-subtle hover:bg-surface-2 hover:text-fg focus-visible:outline-accent absolute top-1/2 right-1 grid size-7 -translate-y-1/2 place-items-center focus-visible:outline-2">
        {shown ?
          <EyeSlashIcon className="size-4" aria-hidden />
        : <EyeIcon className="size-4" aria-hidden />}
      </button>
    </div>
  )
}
