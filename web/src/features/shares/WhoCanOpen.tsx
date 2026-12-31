'use client'

import React, { useId, useState } from 'react'
import Link from 'next/link'
import { cn } from '@/util/cn'
import { useWs } from '@/lib/query'
import { Label } from '@/components/ui/Field'
import { EnvelopeIcon, LinkIcon, XmarkIcon } from '@/components/ui/icons'
import { isAddress, readAddresses, withAddresses } from '@/features/shares/addresses'
import { useSharingPolicy } from '@/features/shares/policy'

// "Who can open it?", the same for a share link and a gift: anyone with the link, or the people it lists.
export interface Audience {
  named: boolean
  emails: string[]
}

export const ANYONE: Audience = { named: false, emails: [] }

// Nobody listed would mean that nobody can open it.
export const isComplete = ({ named, emails }: Audience) => !named || emails.length > 0

// What this server can't do now, and why. Until its answer is there nothing is ruled out; it refuses by itself.
const useKinds = () => {
  const policy = useSharingPolicy()
  const email = useWs('package.options', {}, { staleTime: 60_000 }).data?.email
  const settings = (text: string, section: 'security#sharing' | 'connections#email') => (
    <Link href={`/settings/${section}`} className="text-accent-text hover:underline">
      {text}
    </Link>
  )
  return {
    anyone: policy.modes.includes('public') ? null : <>Turned off on this server. {settings('Open settings', 'security#sharing')}</>,
    named:
      !policy.modes.includes('email_validated') || email?.reason === 'disabled' ? <>Turned off on this server. {settings('Open settings', 'security#sharing')}</>
      : email && !email.available ? <>Not available: this server can’t send email yet. {settings('Set up email', 'connections#email')}</>
      : null,
  }
}

export const WhoCanOpen = ({ value, onChange, note, error }: { value: Audience; onChange: (value: Audience) => void; note?: React.ReactNode; error?: string | null }) => {
  const id = useId()
  const off = useKinds()
  const choices = [
    { named: false, icon: LinkIcon, title: 'Anyone with the link', text: 'Whoever has it can open it, also when somebody passes it on.', off: off.anyone },
    { named: true, icon: EnvelopeIcon, title: 'Only people I name', text: 'One person or several. Each gets a one-time code by email.', off: off.named },
  ]
  return (
    <fieldset className="space-y-3">
      <legend className="mb-2 text-[13px] font-medium text-fg-muted" id={id}>
        Who can open it?
      </legend>
      <div role="radiogroup" aria-labelledby={id} className="grid gap-2 sm:grid-cols-2">
        {choices.map(({ named, icon: Icon, title, text, off }) => {
          const active = value.named === named
          return (
            <div
              key={title}
              className={cn(
                'relative flex items-start gap-2.5 rounded-card border border-line bg-surface-1 p-3 transition-colors',
                active ? 'border-accent-line bg-accent-soft' : off ? '' : 'hover:border-line-strong',
              )}>
              <Icon className={cn('mt-0.5 size-4 shrink-0 text-fg-subtle', active && 'text-accent-text')} aria-hidden />
              <div className="min-w-0">
                <button
                  type="button"
                  role="radio"
                  aria-checked={active}
                  disabled={Boolean(off) && !active}
                  onClick={() => onChange({ ...value, named })}
                  className="text-left text-sm font-medium text-fg after:absolute after:inset-0 after:rounded-card disabled:text-fg-subtle disabled:after:hidden">
                  {title}
                </button>
                <p className="text-xs leading-snug text-fg-subtle">{off ?? text}</p>
              </div>
            </div>
          )
        })}
      </div>
      {value.named ? <Addresses emails={value.emails} onChange={emails => onChange({ named: true, emails })} note={note} error={error} /> : null}
    </fieldset>
  )
}

// Every address is an entry of its own. What is being typed counts as soon as it is an address, so nobody is forgotten who
// was typed and never added.
const Addresses = ({ emails, onChange, note, error }: { emails: string[]; onChange: (emails: string[]) => void; note?: React.ReactNode; error?: string | null }) => {
  const id = useId()
  const [draft, setDraft] = useState('')
  const [unread, setUnread] = useState<string[]>([])
  const typed = draft.trim().toLowerCase()
  const listed = emails.filter(e => e !== typed)

  // What is no address stays in the field; `final` also says so.
  const add = (text: string, final = true) => {
    const { emails: more, rest } = readAddresses(text)
    onChange(withAddresses(listed, more))
    setUnread(final ? rest : [])
    setDraft(rest.join(' '))
  }
  const type = (text: string) => {
    if (/[,;\s]/.test(text.trimStart()) && readAddresses(text).emails.length) return add(text, false)
    setDraft(text)
    setUnread([])
    const now = text.trim().toLowerCase()
    onChange(isAddress(now) ? withAddresses(listed, [now]) : listed)
  }
  const wrong = unread.length ? `${unread.map(w => `“${w}”`).join(', ')} ${unread.length === 1 ? 'is no email address' : 'are no email addresses'}.` : null

  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>Their email addresses</Label>
      <div className="flex max-h-40 flex-wrap items-center gap-1.5 overflow-y-auto rounded-control border border-line-strong bg-well p-1.5 scrollbar-thin focus-within:border-accent-line">
        {listed.length ? (
          <ul className="contents">
            {listed.map(email => (
              <li key={email} className="inline-flex max-w-full items-center gap-1 rounded-full border border-line bg-surface-2 py-0.5 pr-1 pl-2.5 text-xs text-fg">
                <span className="truncate">{email}</span>
                <button
                  type="button"
                  aria-label={`Remove ${email}`}
                  onClick={() => onChange(emails.filter(e => e !== email))}
                  className="rounded-full p-0.5 text-fg-subtle hover:bg-surface-3 hover:text-fg">
                  <XmarkIcon className="size-3" aria-hidden />
                </button>
              </li>
            ))}
          </ul>
        ) : null}
        <input
          id={id}
          type="text"
          inputMode="email"
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          value={draft}
          placeholder={listed.length ? 'Add another' : 'alex@example.com, sam@example.com'}
          onChange={event => type(event.target.value)}
          onPaste={event => {
            const text = event.clipboardData.getData('text')
            if (!readAddresses(text).emails.length) return
            event.preventDefault()
            add(`${draft} ${text}`)
          }}
          onBlur={() => draft.trim() && add(draft)}
          onKeyDown={event => {
            if (event.key === 'Enter' && draft.trim()) {
              event.preventDefault()
              add(draft)
            } else if (event.key === 'Enter') event.preventDefault()
            else if (event.key === 'Backspace' && !draft && listed.length) onChange(listed.slice(0, -1))
          }}
          className="h-6 min-w-40 flex-1 bg-transparent px-1.5 text-sm text-fg outline-none placeholder:text-fg-faint"
        />
      </div>
      {wrong || error ? (
        <p role="alert" className="text-xs text-danger">
          {wrong ?? error}
        </p>
      ) : null}
      {note ?? <p className="text-xs text-fg-subtle">You can paste several at once. They all get the same link.</p>}
    </div>
  )
}
