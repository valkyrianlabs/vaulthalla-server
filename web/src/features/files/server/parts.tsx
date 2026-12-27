import React from 'react'
import { errorMessage, isWsError } from '@/lib/ws/errors'
import { Spinner } from '@/components/ui/Spinner'
import type { Entry } from '@/features/files/entries'
import { reasonText, type StayGroup } from '@/models/localSpace'

export interface BodyProps {
  vault: { id: number; name: string }
  entries: Entry[]
  onClose: () => void
  title: string
}

// Refusals a person reads; the daemon's own text otherwise.
export const refusal = (error: unknown) =>
  isWsError(error, 'denied') ? 'Your role can’t change what stays on this server in this vault.' : errorMessage(error)

export const Line = ({ children }: { children: React.ReactNode }) => <p className="text-fg-muted text-sm">{children}</p>

export const Waiting = ({ text }: { text: string }) => (
  <p className="text-fg-subtle flex items-center gap-2.5 py-4 text-sm" role="status">
    <Spinner className="size-4" /> {text}
  </p>
)

export const stayRows = (groups: StayGroup[]) =>
  groups.map(g => ({ key: `${g.reason}|${g.remote ?? ''}`, text: reasonText(g), files: g.files, bytes: g.bytes, paths: g.paths }))
