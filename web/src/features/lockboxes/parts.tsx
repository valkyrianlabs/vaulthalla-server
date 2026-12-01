'use client'

import React, { useEffect, useRef, useState } from 'react'
import { cn } from '@/util/cn'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Field'
import { notify } from '@/components/ui/Toast'
import { CheckIcon, CopyIcon, EyeIcon, EyeSlashIcon } from '@/components/ui/icons'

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

export const copyText = async (text: string): Promise<boolean> => {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    notify.info('Copy it by hand', 'Clipboard access isn’t available here.')
    return false
  }
}

// A copy button that says "Copied" for a moment. `label` names what is copied, for screen readers.
export const CopyButton = ({
  text,
  label,
  variant = 'secondary',
  size = 'sm',
  children,
  className,
}: {
  text: string
  label: string
  variant?: 'primary' | 'secondary' | 'ghost'
  size?: 'sm' | 'md'
  children?: React.ReactNode
  className?: string
}) => {
  const [copied, setCopied] = useState(false)
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null)
  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current)
    },
    [],
  )
  return (
    <>
      <Button
        size={size}
        variant={variant}
        aria-label={children ? undefined : `Copy ${label}`}
        className={className}
        onClick={async () => {
          if (!(await copyText(text))) return
          setCopied(true)
          if (timer.current) clearTimeout(timer.current)
          timer.current = setTimeout(() => setCopied(false), 1600)
        }}>
        {copied ?
          <CheckIcon aria-hidden />
        : <CopyIcon aria-hidden />}
        {children ?
          copied ?
            'Copied'
          : children
        : null}
      </Button>
      <span className="sr-only" role="status">
        {copied ? `${label} copied` : ''}
      </span>
    </>
  )
}
