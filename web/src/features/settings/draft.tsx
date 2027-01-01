'use client'

import React, { createContext, useCallback, useContext, useEffect, useMemo, useState, useSyncExternalStore } from 'react'
import { changesOf, edit, live, without, type Edits } from '@/features/settings/changes'
import { getEdits, setEdits, useEdits } from '@/features/settings/draftStore'
import type { Json, JsonObject } from '@/features/settings/patch'

interface Draft {
  edits: Edits
  change: (path: string[], value: Json, before: Json | undefined) => void
  // Drops these edits, or all.
  drop: (saved?: Edits) => void
  // What was typed in the search, still there on the way back from a result.
  search: string
  setSearch: (text: string) => void
}

const DraftContext = createContext<Draft | null>(null)

// One draft for all of /settings (the route's layout). The edits are in draftStore, so they are still there after a
// visit to another page.
export const SettingsDraft = ({ children }: { children: React.ReactNode }) => {
  const edits = useEdits()
  const [search, setSearch] = useState('')

  const change = useCallback<Draft['change']>((path, value, before) => setEdits(edit(getEdits(), path, value, before)), [])
  const drop = useCallback<Draft['drop']>(saved => setEdits(saved ? without(getEdits(), saved) : {}), [])
  const draft = useMemo(() => ({ edits, change, drop, search, setSearch }), [edits, change, drop, search])
  return <DraftContext value={draft}>{children}</DraftContext>
}

export const useDraft = () => {
  const draft = useContext(DraftContext)
  if (!draft) throw new Error('useDraft outside of SettingsDraft')
  return draft
}

// What is changed now. An edit the server has by now (somebody else saved it) is dropped, so nothing waits that cannot
// be saved or discarded.
export const useChanges = (settings: JsonObject) => {
  const { edits } = useDraft()
  useEffect(() => {
    const left = live(settings, edits)
    if (left !== edits) setEdits(left)
  }, [settings, edits])
  return changesOf(settings, edits)
}

const onHash = (notify: () => void) => {
  window.addEventListener('hashchange', notify)
  window.addEventListener('popstate', notify)
  return () => {
    window.removeEventListener('hashchange', notify)
    window.removeEventListener('popstate', notify)
  }
}

// The anchor of the address, also after a plain <a href="#…">.
export const useHash = () =>
  useSyncExternalStore(
    onHash,
    () => window.location.hash,
    () => '',
  )
