import { useLayoutEffect, useRef } from 'react'

// More rows leaving at once than this are a filter or another page, not something done to them.
const MOST_LEAVING = 3

// More new ones at once than this are another list.
const MOST_ADDED = 5

// More rows than this move at once: nobody can follow them, and measuring them costs time.
const MOST = 80

// React is done with the row. Its cells fade out over the list, in the widths of the header's.
const fade = (row: HTMLElement, top: number, table: HTMLTableElement, timing: KeyframeAnimationOptions) => {
  const heads = table.tHead?.rows[0]?.cells
  if (!heads || heads.length !== row.children.length || !table.parentElement) return
  const ghost = document.createElement('table')
  ghost.className = table.className
  ghost.inert = true
  ghost.setAttribute('aria-hidden', 'true')
  ghost.style.cssText = `position:absolute;left:0;top:${top}px;width:${table.offsetWidth}px;table-layout:fixed;pointer-events:none`
  const copy = row.cloneNode(true) as HTMLElement
  for (const el of [copy, ...copy.querySelectorAll('[id],[data-testid],[role]')]) for (const name of ['id', 'data-testid', 'data-row', 'role']) el.removeAttribute(name)
  ;[...copy.children].forEach((cell, i) => ((cell as HTMLElement).style.width = `${heads[i].offsetWidth}px`))
  ghost.createTBody().append(copy)
  table.parentElement.append(ghost)
  ghost.animate([{ opacity: 1 }, { opacity: 0, transform: 'translateX(-8px)' }], { ...timing, duration: 140, fill: 'forwards' }).onfinish = () => ghost.remove()
}

// Rows that change places glide there, rows that are new fade in, and the rest closes the gap a removed row leaves.
// A row that is taken out fades where it stood. The first rows of a list just stand there. Rows carry `data-row`.
// `all`: the keys of everything there is, shown or not. A row that wasn't among them a moment ago is lit for a moment; one that
// only comes back from behind a filter isn't.
export const useRowMotion = (all: string[]) => {
  const body = useRef<HTMLTableSectionElement>(null)
  const had = useRef<Set<string> | null>(null)
  const last = useRef<Map<string, { row: HTMLElement; top: number }> | null>(null)
  // After every render on purpose: positions are compared, so a render that moved nothing animates nothing.
  useLayoutEffect(() => {
    const rows = [...(body.current?.children ?? [])] as HTMLElement[]
    if (rows.length > MOST) {
      last.current = null
      had.current = null
      return
    }
    const known = had.current
    had.current = new Set(all)
    const added = known?.size ? all.filter(key => !known.has(key)) : []
    const now = new Map(rows.map(row => [row.dataset.row ?? '', { row, top: row.offsetTop }]))
    const before = last.current
    last.current = now
    if (!before?.size || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
    const style = getComputedStyle(document.documentElement)
    const timing = { duration: 220, easing: style.getPropertyValue('--curve-enter') || 'ease-out' }
    for (const row of rows) {
      const key = row.dataset.row ?? ''
      const was = before.get(key)?.top
      const top = row.offsetTop
      if (was === undefined) {
        row.animate([{ opacity: 0 }, { opacity: 1 }], timing)
        if (added.length <= MOST_ADDED && added.includes(key)) row.animate([{ backgroundColor: 'var(--accent-soft)' }, { backgroundColor: 'var(--accent-soft)', offset: 0.3 }, {}], { duration: 1800, easing: 'ease-out' })
      }
      else if (was !== top) row.animate([{ transform: `translateY(${was - top}px)` }, { transform: 'none' }], timing)
    }
    const gone = [...before].filter(([key, { row }]) => !now.has(key) && !row.isConnected && !key.endsWith(' more'))
    const table = body.current?.parentElement as HTMLTableElement | null
    if (table && gone.length <= MOST_LEAVING) for (const [, { row, top }] of gone) fade(row, top, table, timing)
  })
  return body
}
