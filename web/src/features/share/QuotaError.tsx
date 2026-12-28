'use client'

import React, { useState } from 'react'
import { cn } from '@/util/cn'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { notify } from '@/components/ui/Toast'
import { CheckIcon, CopyIcon, TriangleExclamationIcon } from '@/components/ui/icons'
import { shortageText, type Shortage } from '@/features/share/quota'
import { useShortage } from '@/features/share/quotaStore'

const Details = ({ shortage }: { shortage: Shortage }) => {
  const [copied, setCopied] = useState(false)
  const server = window.location.host
  const { numbers, next, admin } = shortageText(shortage, server)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(admin)
      setCopied(true)
      setTimeout(() => setCopied(false), 1600)
    } catch {
      notify.info('Copy the text yourself', 'Clipboard access isn’t available here.')
    }
  }
  return (
    <>
      <p className="text-[15px] leading-relaxed text-pretty text-fg">{numbers}</p>
      <p className="mt-2 text-sm text-pretty text-fg-muted">{next}</p>
      <div className="mt-6 rounded-card border border-line bg-surface-1 p-4 text-left">
        <div className="mb-2 flex items-center gap-3">
          <p className="min-w-0 flex-1 text-sm font-medium text-fg">Tell the administrator of {server}</p>
          <Button size="sm" onClick={() => void copy()}>
            {copied ? <CheckIcon aria-hidden /> : <CopyIcon aria-hidden />}
            {copied ? 'Copied' : 'Copy'}
          </Button>
        </div>
        <p className="text-[13px] leading-relaxed break-words whitespace-pre-line text-fg-muted select-all" data-testid="quota-admin">
          {admin}
        </p>
      </div>
    </>
  )
}

// Instead of the page: a download or an upload that the server's quota for links has no room for. Nothing of it began.
export const QuotaError = ({ shortage, onRetry, className }: { shortage: Shortage; onRetry?: () => void; className?: string }) => (
  <article role="alert" data-testid="quota-error" className={cn('panel border-danger-line px-6 py-8 text-center sm:px-10 sm:py-10', className)}>
    <div className="mx-auto grid size-14 place-items-center rounded-2xl border border-danger-line bg-danger-soft text-danger">
      <TriangleExclamationIcon className="size-6 text-danger" aria-hidden />
    </div>
    <h1 className="mt-5 mb-3 text-xl font-semibold tracking-tight text-balance text-fg sm:text-2xl">{shortageText(shortage, window.location.host).title}</h1>
    <Details shortage={shortage} />
    {onRetry ? (
      <Button className="mt-6" onClick={onRetry}>
        Try again
      </Button>
    ) : null}
  </article>
)

// The same over a page that goes on: one file of a folder, or an upload.
export const QuotaDialog = () => {
  const shortage = useShortage(state => state.shortage)
  if (!shortage) return null
  const close = () => useShortage.setState({ shortage: null })
  return (
    <Dialog open onOpenChange={open => !open && close()}>
      <DialogContent size="md" title={shortageText(shortage, window.location.host).title}>
        <div data-testid="quota-error">
          <Details shortage={shortage} />
        </div>
        <div className="mt-5 flex justify-end">
          <Button variant="primary" onClick={close}>
            Close
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
