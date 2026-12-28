import React from 'react'
import NextImage from 'next/image'
import { cn } from '@/util/cn'
import { formatBytes, formatDate } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { Field, Input } from '@/components/ui/Field'
import { InlineError } from '@/components/ui/State'
import { ClockIcon, DownloadIcon, EnvelopeIcon, GiftIcon, LockIcon } from '@/components/ui/icons'
import { PickedIcon } from '@/features/packages/Contents'
import { NAME } from '@/features/packages/name'
import { DownloadHelp } from '@/features/transfers/DownloadHelp'
import { countFiles } from '@/features/packages/selection'
import type { Contents } from '@/features/packages/model'
import Logo from '@/public/vaulthalla-logo.png'

export interface RecipientPackage {
  name: string
  recipient: string
  sender: string
  message: string
  until: string | null
  contents: Contents[]
  files: number | null
  size: number | null
}

const SHOWN = 8

const Tile = ({ icon: Icon }: { icon: React.ComponentType<React.SVGProps<SVGSVGElement>> }) => (
  <div className="mx-auto grid size-14 place-items-center rounded-2xl border border-accent-line bg-accent-soft text-accent-text shadow-[0_0_40px_-8px_var(--accent-glow)]">
    <Icon className="size-6" aria-hidden />
  </div>
)

// The page the recipient opens: who it is from, what is in it, one download. Nothing here opens a folder or a file.
export const RecipientCard = ({ pack, single, onDownload, href, started, shareLink }: { pack: RecipientPackage; single?: boolean; onDownload?: () => void; href?: string; started?: boolean; shareLink?: boolean }) => {
  const rest = pack.contents.slice(SHOWN)
  const button = (
    <>
      <DownloadIcon aria-hidden /> {started ? 'Download again' : 'Download'}
      {pack.size === null ? null : <span className="font-normal opacity-80">{formatBytes(pack.size)}</span>}
    </>
  )
  return (
    <article className="panel px-6 py-8 sm:px-10 sm:py-10">
      <Tile icon={shareLink ? DownloadIcon : GiftIcon} />
      <div className="mt-5 text-center">
        {pack.recipient ? <p className="text-sm font-medium text-accent-text">For {pack.recipient}</p> : null}
        <h1 className="mt-1 text-2xl font-semibold tracking-tight text-balance break-words text-fg">{pack.name || `Your ${NAME.one}`}</h1>
        {pack.sender ? <p className="mt-1.5 text-sm text-fg-subtle">from {pack.sender}</p> : null}
      </div>
      {pack.message ? <p className="mx-auto mt-5 max-w-md text-center text-[15px] leading-relaxed text-pretty break-words whitespace-pre-line text-fg-muted">{pack.message}</p> : null}
      <section aria-label="What is inside" className="mt-7">
        <ul className="divide-y divide-line rounded-card border border-line bg-surface-1">
          {pack.contents.slice(0, SHOWN).map((item, i) => (
            <li key={i} className="flex items-center gap-3 px-4 py-2.5 text-sm">
              <PickedIcon item={item} />
              <span className="min-w-0 flex-1 truncate text-fg" title={item.name}>
                {item.name}
              </span>
              <span className="shrink-0 text-xs text-fg-subtle tabular">
                {item.kind === 'dir' ? `${countFiles(item.files)} · ` : ''}
                {formatBytes(item.size)}
              </span>
            </li>
          ))}
          {rest.length ? (
            <li className="px-4 py-2.5 text-sm text-fg-subtle">
              and {rest.length} more
            </li>
          ) : null}
        </ul>
      </section>
      {href ? (
        <Button asChild variant="primary" size="lg" className="mt-6 w-full">
          <a href={href} onClick={onDownload}>
            {button}
          </a>
        </Button>
      ) : (
        <Button variant="primary" size="lg" className="mt-6 w-full" onClick={onDownload}>
          {button}
        </Button>
      )}
      <p className="mt-3 text-center text-xs text-fg-subtle">
        {started ? 'Your browser is saving it. If it stops, continue it from your browser’s downloads.' : single ? 'It arrives as it is, in one file.' : 'It arrives as one ZIP file.'}
      </p>
      {pack.until ? (
        <p className="mt-5 flex items-center justify-center gap-1.5 text-xs text-fg-subtle">
          <ClockIcon className="size-3.5" aria-hidden /> Yours to download until {formatDate(pack.until)}
        </p>
      ) : null}
      {href ? <DownloadHelp href={() => href} zip={!single} /> : null}
    </article>
  )
}

export type Gate = { step: 'email' } | { step: 'code'; email: string }

// Before the package is shown at all: an address on the sender's list, then the code sent to it.
export const EmailGateCard = ({
  gate,
  shareLink,
  busy,
  error,
  onEmail,
  onCode,
  onBack,
}: {
  gate: Gate
  // A share link that is just a download, not a package.
  shareLink?: boolean
  busy?: boolean
  error?: unknown
  onEmail: (email: string) => void
  onCode: (code: string) => void
  onBack: () => void
}) => (
  <article className="panel px-6 py-8 sm:px-10 sm:py-10">
    <Tile icon={gate.step === 'code' || shareLink ? EnvelopeIcon : GiftIcon} />
    <div className="mt-5 text-center">
      <h1 className="text-xl font-semibold tracking-tight text-fg">{gate.step === 'code' ? 'Check your email' : shareLink ? 'Confirm your email' : `Someone sent you a ${NAME.one}`}</h1>
      <p className="mx-auto mt-2 max-w-sm text-sm text-pretty text-fg-subtle">
        {gate.step === 'email' ?
          'It opens only for the people its sender listed. Enter the email address you are listed with, and we’ll send you a code.'
        : `If ${gate.email} is on the list, a code is on its way. It works for a few minutes.`}
      </p>
    </div>
    <form
      key={gate.step}
      className="mx-auto mt-7 max-w-sm space-y-4"
      onSubmit={event => {
        event.preventDefault()
        const value = String(new FormData(event.currentTarget).get('value') ?? '').trim()
        if (gate.step === 'email') onEmail(value)
        else onCode(value)
      }}>
      {gate.step === 'email' ? (
        <Field label="Your email" htmlFor="gate">
          <Input id="gate" name="value" type="email" autoComplete="email" autoFocus required className="h-11 text-base" />
        </Field>
      ) : (
        <Field label="Code" htmlFor="gate">
          <Input id="gate" name="value" inputMode="numeric" autoComplete="one-time-code" autoFocus required className="h-11 text-center text-lg tracking-[0.3em] tabular" />
        </Field>
      )}
      <InlineError error={error} />
      <Button type="submit" variant="primary" size="lg" className="w-full" loading={busy}>
        {gate.step === 'email' ? 'Send me a code' : shareLink ? 'Confirm and download' : 'Open it'}
      </Button>
      {gate.step === 'code' ? (
        <button type="button" onClick={onBack} className="w-full text-center text-xs text-fg-subtle hover:text-fg">
          Use another address, or send a new code
        </button>
      ) : null}
    </form>
  </article>
)

// Paused, over, unknown, or the server that has it can't be reached.
export const ClosedCard = ({ title, text, icon = LockIcon, action }: { title: string; text: string; icon?: React.ComponentType<React.SVGProps<SVGSVGElement>>; action?: React.ReactNode }) => (
  <article className="panel px-6 py-12 text-center sm:px-10">
    <Tile icon={icon} />
    <h1 className="mt-5 text-xl font-semibold tracking-tight text-fg">{title}</h1>
    <p className="mx-auto mt-2 max-w-sm text-sm text-pretty text-fg-subtle">{text}</p>
    {action ? <div className="mt-6">{action}</div> : null}
  </article>
)

export const RecipientFrame = ({ children, className }: { children: React.ReactNode; className?: string }) => (
  <div
    className={cn(
      'follows-device flex flex-col items-center bg-bg px-4 py-8 text-fg sm:py-14',
      'bg-[radial-gradient(900px_460px_at_50%_-10%,var(--accent-soft),transparent_70%)]',
      className,
    )}>
    <main className="my-auto w-full max-w-xl">{children}</main>
    <footer className="mt-8 flex items-center gap-2 text-xs text-fg-faint">
      <NextImage src={Logo} alt="" width={18} height={18} className="size-4.5" />
      Sent with Vaulthalla
    </footer>
  </div>
)
