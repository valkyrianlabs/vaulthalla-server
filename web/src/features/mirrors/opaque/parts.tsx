'use client'

import React from 'react'
import { WsError } from '@/lib/ws/errors'
import { PeerError } from '@/features/peers/parts'
import { refusalSentence } from './model'

// A refusal from a mirror.opaque.* command: a typed one in the console's words (copy.ts), its code kept beside it;
// any other with the server's own sentence and code, as PeerError shows every linked-server refusal. Lazy chunk only.
export const OpaqueError = ({
  error,
  fallback,
  side = 'core',
  className,
}: {
  error: unknown
  fallback: string
  side?: 'core' | 'host'
  className?: string
}) => {
  const sentence = error instanceof WsError ? refusalSentence(error.code, side) : null
  const shown = sentence && error instanceof WsError ? new WsError(error.kind, sentence, error.code, error.data) : error
  return <PeerError error={shown} fallback={fallback} className={className} />
}
