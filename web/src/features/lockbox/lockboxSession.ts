'use client'

import { WsClient } from '@/lib/ws/client'
import type { LockboxPublicOpenResponse } from '@/models/lockbox'
import { parseEnvelope, seal, templateHash, toBase64, equalBytes } from './seal.ts'
import type { LockboxLink } from './link.ts'
import { buildPayloadJson, type Answers, type LockboxTemplate } from './template.ts'

// The anonymous client's socket: its own `/ws/lockbox` handshake, which runs only lockbox.public.open and
// lockbox.public.submit. No session, no token, no cookie: a reconnect is a fresh socket and nothing is lost.
export const lockboxApi = new WsClient({ path: '/ws/lockbox' })

export const openLockbox = (token: string): Promise<LockboxPublicOpenResponse> => lockboxApi.send('lockbox.public.open', { token })

export interface OpenRequest {
  lockboxId: string
  // The template exactly as the node served it: rendered from, and hashed into the envelope, unchanged.
  rawTemplate: string
  template: LockboxTemplate
}

// Seals the answers to the key in the link, proves the envelope commits to the request on screen (this lockbox and
// the exact template string the page rendered), and sends it. Returns the node's sealed_at.
export const sealAndSubmit = async (link: LockboxLink, request: OpenRequest, answers: Answers) => {
  const envelope = await seal({
    recipientKey: link.recipientKey,
    lockboxId: request.lockboxId,
    template: request.rawTemplate,
    payload: buildPayloadJson(request.template, answers),
  })
  const header = parseEnvelope(envelope)
  if (header.lockboxId !== request.lockboxId.toLowerCase() || !equalBytes(header.templateSha256, await templateHash(request.rawTemplate)))
    throw new Error('The sealed answer does not match this request. Nothing was sent.')
  const response = await lockboxApi.send('lockbox.public.submit', { token: link.token, envelope: toBase64(envelope) })
  envelope.fill(0)
  return response.sealed_at ?? null
}
