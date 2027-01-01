'use client'

import { useEffect, useState, useSyncExternalStore } from 'react'

export const usePageVisible = () => {
  const [visible, setVisible] = useState(true)
  useEffect(() => {
    const update = () => setVisible(document.visibilityState === 'visible')
    update()
    document.addEventListener('visibilitychange', update)
    return () => document.removeEventListener('visibilitychange', update)
  }, [])
  return visible
}

// The section the address names. A link to a section of the page one is on changes the address without an event, so a click is
// followed by another look.
const onHash = (changed: () => void) => {
  const later = () => setTimeout(changed, 50)
  window.addEventListener('hashchange', changed)
  window.addEventListener('popstate', changed)
  document.addEventListener('click', later)
  return () => {
    window.removeEventListener('hashchange', changed)
    window.removeEventListener('popstate', changed)
    document.removeEventListener('click', later)
  }
}
export const useHash = () => useSyncExternalStore(onHash, () => decodeURIComponent(window.location.hash.slice(1)), () => '')
