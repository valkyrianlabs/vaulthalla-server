'use client'

import React from 'react'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { InlineError } from '@/components/ui/State'
import { CopyIconButton } from '@/components/ui/Copy'
import { RESTART_COMMAND, type Change } from '@/features/settings/changes'
import { validate } from '@/features/settings/fields'

// Every change of the draft, from all groups, before it is written.
export default function ReviewDialog({
  changes,
  busy,
  error,
  blocked,
  onSave,
  onClose,
}: {
  changes: Change[]
  busy: boolean
  error: unknown
  blocked: boolean
  onSave: () => void
  onClose: () => void
}) {
  const restarts = changes.filter(c => c.restart).length
  return (
    <Dialog open onOpenChange={open => !open && !busy && onClose()}>
      <DialogContent
        size="lg"
        title="Review changes"
        description="Only these values are written to config.yaml."
        footer={
          <>
            <Button variant="ghost" onClick={onClose} disabled={busy}>
              Keep editing
            </Button>
            <Button variant="primary" onClick={onSave} loading={busy} disabled={blocked}>
              Save changes
            </Button>
          </>
        }>
        <ul aria-label="Changes" className="divide-line divide-y">
          {changes.map(({ setting, value, before, after, restart }) => {
            const problem = validate(setting.def.type, value)
            return (
              <li key={setting.key} className="py-3 first:pt-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-fg text-sm font-medium">{setting.def.label}</span>
                  {restart ?
                    <Badge tone="warn" className="h-5 px-2 text-[11px]">
                      needs a restart
                    </Badge>
                  : null}
                </div>
                <p className="text-fg-subtle text-xs">
                  {[setting.group.label, setting.section.label, setting.block].filter(Boolean).join(' › ')}
                </p>
                <dl className="mt-2 grid gap-x-4 gap-y-1 text-sm sm:grid-cols-2">
                  <div className="min-w-0">
                    <dt className="text-fg-subtle text-xs">Now</dt>
                    <dd className="text-fg-muted break-words">{before}</dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-fg-subtle text-xs">New</dt>
                    <dd className="text-accent-text font-medium break-words">{after}</dd>
                  </div>
                </dl>
                {problem ?
                  <p className="text-danger mt-1.5 text-xs">{problem}</p>
                : setting.def.changeWarning ?
                  <p className="text-warn mt-1.5 text-xs">{setting.def.changeWarning}</p>
                : null}
              </li>
            )
          })}
        </ul>
        {restarts ?
          <div className="rounded-control border-line bg-surface-1 mt-2 border px-3 py-2.5">
            <p className="text-fg-muted text-sm">
              {restarts === 1 ? 'One change takes' : `${restarts} changes take`} effect after a restart. Once saved, run this on
              the server:
            </p>
            <div className="bg-well rounded-control border-line mt-2 flex items-center justify-between gap-2 border py-1 pr-1 pl-3">
              <code className="text-fg min-w-0 font-mono text-xs break-all">{RESTART_COMMAND}</code>
              <CopyIconButton text={RESTART_COMMAND} label="Copy the command" className="size-7" />
            </div>
          </div>
        : null}
        {error ?
          <InlineError error={error} className="mt-3" />
        : null}
      </DialogContent>
    </Dialog>
  )
}
