'use client'

// The console's side of step-up (#359): WsClient calls requestStepUp when a command refused with step_up_required;
// the shell mounts the Step-up dialog (features/auth/stepup, loaded on first use), which runs auth.stepup.begin /
// .finish, and the client resends the original request once it resolves true. One dialog at a time: a second refusal
// waits its turn. Kept tiny: it is in every page's first load (the parsing and wording live in models/stepUp.ts).
//
// Identity checks (design/core/identity-gates.md) verify the whole sign-in, so opening a protected vault may refuse
// several requests at once: one dialog answers them all (a queued identity refusal takes the answer the person just
// gave instead of asking again).

import { create } from 'zustand'
import type { WsError } from '@/lib/ws/errors'

export interface StepUpPrompt {
  id: number
  error: WsError
  // The ws command (or HTTP lane) that was refused, when known.
  command?: string
  resolve: (granted: boolean) => void
}

export const useStepUp = create<{ prompt: StepUpPrompt | null }>(() => ({ prompt: null }))

let queue: Promise<unknown> = Promise.resolve()
let prompts = 0
let lastIdentity: { granted: boolean; at: number } | null = null

const isIdentity = (error: WsError) => error.data?.family === 'identity' || error.code === 'identity_check_paused'

export const requestStepUp = (error: WsError, command?: string): Promise<boolean> => {
  if (typeof window === 'undefined') return Promise.resolve(false)
  const asked = Date.now()
  const ask = () => {
    if (isIdentity(error) && lastIdentity && lastIdentity.at >= asked) return Promise.resolve(lastIdentity.granted)
    return new Promise<boolean>(resolve =>
      useStepUp.setState({
        prompt: {
          id: ++prompts,
          error,
          command,
          resolve: granted => {
            if (isIdentity(error)) lastIdentity = { granted, at: Date.now() }
            useStepUp.setState({ prompt: null })
            resolve(granted)
          },
        },
      }),
    )
  }
  const next = queue.then(ask, ask)
  queue = next.catch(() => undefined)
  return next
}

export const resetStepUp = () => useStepUp.getState().prompt?.resolve(false)
