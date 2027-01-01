import React, { useLayoutEffect, useRef } from 'react'

// How a menu, popover, dialog or sheet goes: the last thing it renders. React and Radix are done with the surface at once:
// the focus is back where it was, nothing in it can be pressed, and the same button opens it again right away. Its node
// alone stays on the page for the exit (`data-leaving`, the exit animations in the surface's own classes), also when a
// page drops the whole dialog instead of closing it. Opening it again during that time calls the exit off: the new
// surface goes on from where the old one was.
//
// `here`: the surface stands in the page and not in a portal of its own. It leaves from the place it had on the screen.

const leaving = new Map<HTMLElement, { surface: HTMLElement; id: string }>()

const withdraw = (node: HTMLElement) => {
  leaving.delete(node)
  node.remove()
}

const leave = (node: HTMLElement, surface: HTMLElement, scrolled: [Element, number][]) => {
  const id = surface.id
  for (const el of [node, ...node.querySelectorAll('[id],[data-testid],[role],[name]')])
    for (const name of ['id', 'data-testid', 'role', 'name']) el.removeAttribute(name)
  node.inert = true
  node.setAttribute('aria-hidden', 'true')
  surface.dataset.leaving = ''
  document.body.append(node)
  for (const [el, top] of scrolled) el.scrollTop = top
  leaving.set(node, { surface, id })
  void Promise.allSettled(surface.getAnimations().map(a => a.finished)).then(() => withdraw(node))
}

// The same surface (Radix keeps its id) was on its way out: it turns round instead of starting over.
const turnRound = (surface: HTMLElement) => {
  for (const [node, was] of leaving) {
    if (!surface.id || was.id !== surface.id) continue
    const { opacity, transform } = getComputedStyle(was.surface)
    withdraw(node)
    surface.style.animation = 'none'
    surface.animate([{ opacity, transform }, {}], { duration: 140, easing: 'ease-out' })
  }
}

// What had the focus until this moment: the button of a menu that closes for the dialog its entry opens, or a button
// whose focus is on its way into a field of the dialog it opened.
let had: HTMLElement | null = null
export const justFocused = () => had
const hold = (el: HTMLElement | null) => {
  had = el
  setTimeout(() => (had = null))
}
if (typeof document !== 'undefined') document.addEventListener('focusout', event => hold(event.target as HTMLElement), true)

export const Leaves = ({ here = false }: { here?: boolean }) => {
  const mark = useRef<HTMLSpanElement>(null)
  useLayoutEffect(() => {
    const surface = mark.current?.parentElement
    if (!surface) return
    turnRound(surface)
    return () => {
      if (surface.contains(document.activeElement)) hold(document.getElementById(surface.getAttribute('aria-labelledby') ?? ''))
      // What the portal put into the page: the surface itself, or the frame that positions it.
      let node = surface
      while (!here && node.parentElement && node.parentElement !== document.body) node = node.parentElement
      if (!node.parentElement) return
      const scrolled = [surface, ...surface.querySelectorAll('*')].filter(el => el.scrollTop).map((el): [Element, number] => [el, el.scrollTop])
      const box = here ? surface.getBoundingClientRect() : null
      // React takes the node out right after this; if it doesn't (development runs effects twice), nothing left.
      queueMicrotask(() => {
        if (node.isConnected) return
        if (box) Object.assign(surface.style, { position: 'fixed', inset: 'auto', left: `${box.left}px`, top: `${box.top}px`, width: `${box.width}px`, height: `${box.height}px`, margin: '0' })
        leave(node, surface, scrolled)
      })
    }
  }, [here])
  return <span ref={mark} hidden />
}
