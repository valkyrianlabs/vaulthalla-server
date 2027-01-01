'use client'

// What opens beside a page or above it and is in the address (?finding=, ?trend=, a vault's ?check=).

import { useRef } from 'react'

// Opening it is a step Back undoes; closing takes that step back, or only changes the address when the page was opened by the link
// itself.
export const useStep = () => {
  const stepped = useRef(false)
  return {
    open: (href: string) => {
      stepped.current = true
      window.history.pushState(null, '', href)
    },
    change: (href: string) => window.history.replaceState(null, '', href),
    close: (href: string) => {
      if (stepped.current) window.history.back()
      else window.history.replaceState(null, '', href)
      stepped.current = false
    },
  }
}

// The address of this page with the parameter, or without it.
export const hrefWith = (name: string, value: string | null) => {
  const url = new URL(window.location.href)
  if (value === null) url.searchParams.delete(name)
  else url.searchParams.set(name, value)
  return url.toString()
}

export interface Origin {
  // Where the title stood when it was opened, and its size.
  rect: DOMRect
  fontSize: number
  // What was clicked: the focus goes back to it.
  opener: HTMLElement | null
}

// A title that travels carries `data-finding-title` and stands inside the button that opens it.
export const originOf = (title: HTMLElement | null): Origin | null =>
  title && { rect: title.getBoundingClientRect(), fontSize: Number.parseFloat(getComputedStyle(title).fontSize), opener: title.closest('button') }
