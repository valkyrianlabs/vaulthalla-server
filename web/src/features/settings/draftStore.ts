'use client'

import { useSyncExternalStore } from 'react'
import { onSessionReset } from '@/lib/session'
import type { Edits } from '@/features/settings/changes'

// The unsaved settings, kept outside the Settings pages: going to another page and back loses nothing, and the sidebar
// can say that changes wait there. Gone with the session, and with the tab (after the browser has asked).

const NONE: Edits = {}
let edits = NONE
const listeners = new Set<() => void>()
const guard = (event: BeforeUnloadEvent) => event.preventDefault()

export const getEdits = () => edits

export const setEdits = (next: Edits) => {
  const before = edits
  edits = Object.keys(next).length ? next : NONE
  if ((before === NONE) !== (edits === NONE)) window[edits === NONE ? 'removeEventListener' : 'addEventListener']('beforeunload', guard)
  for (const notify of listeners) notify()
}

const onEdits = (notify: () => void) => {
  listeners.add(notify)
  return () => {
    listeners.delete(notify)
  }
}

onSessionReset(() => setEdits(NONE))

export const useEdits = () => useSyncExternalStore(onEdits, getEdits, () => NONE)
// How many settings somebody changed and has not saved.
export const useUnsavedSettings = () =>
  useSyncExternalStore(
    onEdits,
    () => Object.keys(edits).length,
    () => 0,
  )
