'use client'

import React, { useState } from 'react'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Button } from '@/components/ui/Button'
import { Spinner } from '@/components/ui/Spinner'
import { CircleExclamationIcon } from '@/components/ui/icons'
import { cn } from '@/util/cn'
import { formatInt } from '@/lib/format'
import { incomingText, keptNote, noteOf, summaryOf, summaryText, thereText, titleOf, type Note, type Taken } from '@/models/replace'
import { errorMessage } from '@/lib/ws/errors'
import { api } from '@/lib/session'
import { invalidate } from '@/lib/query'
import { sendRecoveryUpdate } from '@/features/recovery/update'
import type { ReplaceQuestion } from '@/features/files/upload/replace'

const LISTED = 50

// Names an upload wants are taken: one answer for all of them. Closing it cancels the upload.
export default function ReplaceDialog({ question }: { question: ReplaceQuestion }) {
  const { taken, others, comparing, vaultId, answer } = question
  const [versions, setVersions] = useState(false)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState<string | null>(null)
  const kept = versions ? { ...question.kept, kept: 'version' as const } : question.kept
  const sum = summaryOf(taken)
  const unchanged = sum.same === taken.length
  const one = taken.length === 1 ? taken[0] : null
  const offers = Boolean(sum.replaceable) && !unchanged
  const attempt = (work: () => Promise<void>) => {
    setBusy(true)
    setFailed(null)
    void work()
      .catch(error => setFailed(errorMessage(error)))
      .finally(() => setBusy(false))
  }
  const neverAsk = () =>
    attempt(async () => {
      await api.send('fs.replace.ask.set', { ask: false })
      void invalidate('fs.replace.ask.get')
      answer('replace')
    })
  const keepVersions = () =>
    attempt(async () => {
      await sendRecoveryUpdate(vaultId, { local_versioning: { enabled: true } })
      setVersions(true)
    })
  return (
    <Dialog open onOpenChange={open => !open && answer(null)}>
      <DialogContent
        title={titleOf(taken)}
        description={
          unchanged ?
            one ? 'With the same content. There is nothing to upload.'
            : 'With the same content. They don’t have to be uploaded again.'
          : one ? undefined
          : `Your answer applies to all ${formatInt(taken.length)} files.`
        }
        data-testid="replace"
        footer={
          <>
            <Button variant="ghost" onClick={() => answer(null)}>
              Cancel
            </Button>
            <Button variant={sum.replaceable ? 'secondary' : 'primary'} onClick={() => answer('both')}>
              Keep both
            </Button>
            {sum.replaceable ?
              <Button variant="primary" autoFocus onClick={() => answer('replace')}>
                {unchanged ? 'Done' : 'Replace'}
              </Button>
            : null}
          </>
        }>
        <div className="space-y-4 text-sm">
          {one ? <Pair file={one} /> : <Many taken={taken} />}
          {comparing ?
            <p className="text-fg-subtle flex items-center gap-2">
              <Spinner className="size-4" /> Comparing the contents. You don’t have to wait for it.
            </p>
          : null}
          {one ? null : summaryText(sum).map(note => <Line key={note.text} note={note} />)}
          {sum.replaceable && !unchanged ?
            <Line note={keptNote(kept, sum.replaceable - sum.same, sum.large)} />
          : null}
          {others ?
            <p className="text-fg-subtle">{others === 1 ? '1 other file is new here.' : `${formatInt(others)} other files are new here.`}</p>
          : null}
          {offers && (question.kept.asks || (question.kept.may_keep_versions && !versions)) ?
            <div className="border-line flex flex-wrap gap-x-5 gap-y-2 border-t pt-3 text-xs">
              {question.kept.asks ?
                <TextButton disabled={busy} onClick={neverAsk}>
                  Replace and don’t ask me again
                </TextButton>
              : null}
              {question.kept.may_keep_versions && !versions ?
                <TextButton disabled={busy} onClick={keepVersions}>
                  Keep earlier versions in this vault
                </TextButton>
              : null}
            </div>
          : null}
          {failed ? <Line note={{ tone: 'warn', text: failed }} /> : null}
        </div>
      </DialogContent>
    </Dialog>
  )
}

const TextButton = (props: React.ButtonHTMLAttributes<HTMLButtonElement>) => (
  <button type="button" className="text-accent-text rounded hover:underline disabled:opacity-50" {...props} />
)

const Line = ({ note }: { note: Note }) => (
  <p className={cn('flex items-start gap-2', note.tone === 'warn' ? 'text-warn' : 'text-fg-muted')}>
    {note.tone === 'warn' ? <CircleExclamationIcon className="mt-0.5 size-4 shrink-0" aria-hidden /> : null}
    <span>{note.text}</span>
  </p>
)

const Pair = ({ file }: { file: Taken }) => {
  const note = noteOf(file)
  return (
    <>
      <dl className="rounded-control border-line divide-line divide-y border">
        {[
          ['Here now', file.check.there === 'file' ? thereText(file.check) : 'A folder'],
          ['Your file', incomingText(file)],
        ].map(([label, text]) => (
          <div key={label} className="flex flex-wrap items-baseline justify-between gap-x-4 px-3 py-2.5">
            <dt className="text-fg-muted">{label}</dt>
            <dd className="text-fg">{text}</dd>
          </div>
        ))}
      </dl>
      {note && file.check.same !== 'now' ? <Line note={note} /> : null}
    </>
  )
}

const Many = ({ taken }: { taken: Taken[] }) => (
  <ul className="rounded-control border-line divide-line max-h-64 divide-y overflow-y-auto border">
    {taken.slice(0, LISTED).map(file => {
      const note = noteOf(file)
      return (
        <li key={file.check.name} className="px-3 py-2">
          <p className="text-fg truncate" title={file.check.name}>
            {file.check.name}
          </p>
          {note ? <p className={cn('text-xs', note.tone === 'warn' ? 'text-warn' : 'text-fg-subtle')}>{note.text}</p> : null}
        </li>
      )
    })}
    {taken.length > LISTED ? <li className="text-fg-subtle px-3 py-2">and {formatInt(taken.length - LISTED)} more</li> : null}
  </ul>
)
