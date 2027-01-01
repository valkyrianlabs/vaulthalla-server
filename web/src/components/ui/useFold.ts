import { useLayoutEffect, useRef, useState } from 'react'

// How many of `most` columns have to go so that the table fits its frame. It is measured, so it holds for any content and
// any frame, and a column comes back once there is room for it again. All of it happens before the frame is painted.
// `over`: it doesn't fit with all of them gone either, so it has to scroll.
export const useFold = (most: number) => {
  const frame = useRef<HTMLDivElement>(null)
  const [folded, setFolded] = useState(0)
  const [over, setOver] = useState(false)
  // The width the table needed with n columns folded, for those that were too wide.
  const needs = useRef<number[]>([])
  const [width, setWidth] = useState(0)

  useLayoutEffect(() => {
    const el = frame.current
    if (!el) return
    const observer = new ResizeObserver(() => setWidth(el.clientWidth))
    observer.observe(el)
    return () => observer.disconnect()
  }, [])

  useLayoutEffect(() => {
    setFolded(now => {
      const fits = needs.current.findIndex((need, n) => n < now && need <= width)
      return fits < 0 ? now : fits
    })
  }, [width])

  // After every render on purpose: new rows can need more room. The table itself is measured, not what its frame could
  // scroll: a hidden tooltip counts there.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useLayoutEffect(() => {
    const el = frame.current
    const table = el?.firstElementChild as HTMLElement | null
    if (!el?.clientWidth || !table) return
    const wide = table.offsetWidth > el.clientWidth + 1
    if (wide && folded < most) {
      needs.current[folded] = table.offsetWidth
      setFolded(folded + 1)
    } else setOver(wide)
  })

  return { frame, folded: Math.min(folded, most), over }
}
