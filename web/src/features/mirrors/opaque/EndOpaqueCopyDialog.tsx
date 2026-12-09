'use client'

import React, { useId, useState } from 'react'
import { useWsMutation } from '@/lib/query'
import { Button } from '@/components/ui/Button'
import { Dialog, DialogClose, DialogContent } from '@/components/ui/Dialog'
import { notify } from '@/components/ui/Toast'
import { ChoiceCards } from '@/features/mirrors/parts'
import { OPAQUE_MIRROR_COPY as C } from './copy'
import { OPAQUE_READS, endNote, endPayload, serverName, type EndChoice, type OpaqueLink } from './model'
import { OpaqueError } from './parts'

// End an accepted opaque copy on its key owner (mirror.opaque.end {link, remove_copy}): the two choices are explicit,
// each with its consequence, and none is chosen for the person. Removing it there takes the data-destroy step-up bound
// to the link, through the shell's dialog. The row then shows Ending until the other server is told. Loaded with
// next/dynamic from the opaque copies panel and mounted only while open.
export default function EndOpaqueCopyDialog({
  link,
  open,
  onOpenChange,
}: {
  link: OpaqueLink
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const name = useId()
  const server = serverName(link)
  const [choice, setChoice] = useState<EndChoice | null>(null)
  const end = useWsMutation('mirror.opaque.end', {
    toPayload: (c: EndChoice) => endPayload(link, c),
    invalidates: [...OPAQUE_READS],
    onSuccess: data => {
      notify.success(C.endStarted(data.link.display_name), endNote(data.link) ?? undefined)
      onOpenChange(false)
    },
  })
  return (
    <Dialog open={open} onOpenChange={next => (end.isPending ? undefined : onOpenChange(next))}>
      <DialogContent
        title={C.endTitle(link.display_name)}
        description={C.endBody(server)}
        size="md"
        data-testid="opaque-end-dialog"
        footer={
          <>
            <DialogClose asChild>
              <Button variant="ghost">{C.keepCopying}</Button>
            </DialogClose>
            <Button
              variant="danger-solid"
              loading={end.isPending}
              disabled={!choice}
              onClick={() => choice && end.mutate(choice)}
              data-testid="opaque-end-confirm">
              {C.endConfirm}
            </Button>
          </>
        }>
        <ChoiceCards
          name={name}
          legend={C.endLegend(server)}
          value={choice}
          onChange={setChoice}
          testId="opaque-end-choice"
          options={[
            { value: 'remove', title: C.endRemove, hint: C.endRemoveHint(server) },
            { value: 'keep', title: C.endKeep, hint: C.endKeepHint(server) },
          ]}
        />
        <OpaqueError error={end.error} fallback={C.endFailed} className="mt-4" />
      </DialogContent>
    </Dialog>
  )
}
