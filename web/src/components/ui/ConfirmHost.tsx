'use client'

import React, { useState } from 'react'
import { Dialog, DialogContent } from '@/components/ui/Dialog'
import { Button } from '@/components/ui/Button'
import { Input } from '@/components/ui/Field'
import { useConfirmStore } from '@/components/ui/Confirm'

export const ConfirmHost = () => {
  const asked = useConfirmStore(state => state.request)
  // The question stays readable while its dialog closes.
  const [request, setRequest] = useState(asked)
  if (asked && asked !== request) setRequest(asked)
  const [typed, setTyped] = useState('')

  const close = (ok: boolean) => {
    asked?.resolve(ok)
    useConfirmStore.setState({ request: null })
    setTyped('')
  }

  const blocked = Boolean(request?.typeToConfirm) && typed !== request?.typeToConfirm
  const plain = !request?.description || typeof request.description === 'string'

  return (
    <Dialog open={Boolean(asked)} onOpenChange={open => !open && close(false)}>
      {request ? (
        <DialogContent
          size="sm"
          title={request.title}
          description={plain ? (request.description as string) : undefined}
          footer={
            <>
              <Button variant="ghost" onClick={() => close(false)}>
                {request.cancelLabel ?? 'Cancel'}
              </Button>
              <Button
                variant={request.tone === 'primary' ? 'primary' : 'danger-solid'}
                disabled={blocked}
                onClick={() => close(true)}
                autoFocus={!request.typeToConfirm}>
                {request.confirmLabel ?? 'Confirm'}
              </Button>
            </>
          }>
          {plain && !request.typeToConfirm ? null : (
            <>
              {plain ? null : <div className="text-sm text-fg-muted">{request.description}</div>}
              {request.typeToConfirm ? (
                <div className="mt-1 space-y-2 text-sm text-fg-muted">
                  <p>
                    Type <span className="font-mono text-fg">{request.typeToConfirm}</span> to confirm.
                  </p>
                  <Input
                    autoFocus
                    value={typed}
                    onChange={event => setTyped(event.target.value)}
                    aria-label={`Type ${request.typeToConfirm} to confirm`}
                    onKeyDown={event => {
                      if (event.key === 'Enter' && !blocked) close(true)
                    }}
                  />
                </div>
              ) : null}
            </>
          )}
        </DialogContent>
      ) : null}
    </Dialog>
  )
}
