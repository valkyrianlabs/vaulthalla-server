import { useLayoutEffect, useRef } from 'react'

// More rows than this move at once: nobody can follow them, and measuring them costs time.
const MOST = 80

// Rows that change places glide there, rows that are new fade in, and the rest closes the gap a removed row leaves.
// The first rows of a list just stand there. Rows carry `data-row`.
export const useRowMotion = () => {
  const body = useRef<HTMLTableSectionElement>(null)
  const last = useRef<Map<string, number> | null>(null)
  // After every render on purpose: positions are compared, so a render that moved nothing animates nothing.
  useLayoutEffect(() => {
    const rows = [...(body.current?.children ?? [])] as HTMLElement[]
    if (rows.length > MOST) {
      last.current = null
      return
    }
    const now = new Map(rows.map(row => [row.dataset.row ?? '', row.offsetTop]))
    const before = last.current
    last.current = now
    if (!before?.size || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
    const style = getComputedStyle(document.documentElement)
    const timing = { duration: 220, easing: style.getPropertyValue('--curve-enter') || 'ease-out' }
    for (const row of rows) {
      const key = row.dataset.row ?? ''
      const was = before.get(key)
      if (was === undefined) row.animate([{ opacity: 0 }, { opacity: 1 }], timing)
      else if (was !== now.get(key)) row.animate([{ transform: `translateY(${was - now.get(key)!}px)` }, { transform: 'none' }], timing)
    }
  })
  return body
}
