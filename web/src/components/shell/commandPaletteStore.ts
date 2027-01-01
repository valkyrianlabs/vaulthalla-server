'use client'

import { useEffect } from 'react'
import { create } from 'zustand'

interface PaletteState {
  open: boolean
  setOpen: (open: boolean) => void
  // What the palette asked the next page to do, e.g. to open its "Link a server" dialog.
  called: string | null
}

export const useCommandPalette = create<PaletteState>(set => ({ open: false, called: null, setOpen: open => set({ open }) }))

export const loadPalette = () => import('@/components/shell/CommandPalette')

if (typeof window !== 'undefined') {
  window.addEventListener('keydown', event => {
    // ⌘ or Ctrl comes down first: the palette is on its way before K is.
    if (event.key === 'Meta' || event.key === 'Control') void loadPalette()
    // ⌘K / Ctrl+K anywhere toggles the palette.
    else if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault()
      useCommandPalette.setState(state => ({ open: !state.open }))
    }
  })
}

// A page's side of an action of the palette: `run` gets what was asked for and answers whether that was its own. In a new
// tab it comes with the address (#link-server).
export const useCalled = (run: (what: string) => boolean) => {
  const called = useCommandPalette(state => state.called)
  useEffect(() => {
    const hash = location.hash.slice(1)
    const what = called ?? hash
    if (!what || !run(what)) return
    if (called) useCommandPalette.setState({ called: null })
    if (hash === what) history.replaceState(history.state, '', location.pathname + location.search)
  })
}

// The pages visited last, the newest first: addresses only. Signing out clears them with everything else of ours.
const PLACES = 'vaulthalla-places'
export const lastPlaces = (): string[] => {
  try {
    const kept = JSON.parse(localStorage.getItem(PLACES) ?? '[]')
    return Array.isArray(kept) ? kept.filter(p => typeof p === 'string') : []
  } catch {
    return []
  }
}
export const rememberPlace = (path: string) => {
  try {
    localStorage.setItem(PLACES, JSON.stringify([path, ...lastPlaces().filter(p => p !== path)].slice(0, 20)))
  } catch {
    // No storage: nothing is remembered.
  }
}
