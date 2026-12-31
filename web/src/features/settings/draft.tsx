'use client'

import React, { createContext, useCallback, useContext, useEffect, useMemo, useState, useSyncExternalStore } from 'react'
import { edit, without, type Edits } from '@/features/settings/changes'
import type { Json } from '@/features/settings/patch'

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

// One draft for all of /settings (the route's layout), so going from group to group loses nothing.
export const SettingsDraft = ({ children }: { children: React.ReactNode }) => {
  const [edits, setEdits] = useState<Edits>({})
  const [search, setSearch] = useState('')

  const dirty = Object.keys(edits).length > 0
  useEffect(() => {
    if (!dirty) return
    const guard = (event: BeforeUnloadEvent) => event.preventDefault()
    window.addEventListener('beforeunload', guard)
    return () => window.removeEventListener('beforeunload', guard)
  }, [dirty])

  const change = useCallback<Draft['change']>((path, value, before) => setEdits(e => edit(e, path, value, before)), [])
  const drop = useCallback<Draft['drop']>(saved => setEdits(e => (saved ? without(e, saved) : {})), [])
  const draft = useMemo(() => ({ edits, change, drop, search, setSearch }), [edits, change, drop, search])
  return <DraftContext value={draft}>{children}</DraftContext>
}

export const useDraft = () => {
  const draft = useContext(DraftContext)
  if (!draft) throw new Error('useDraft outside of SettingsDraft')
  return draft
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
