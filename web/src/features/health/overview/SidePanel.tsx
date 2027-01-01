'use client'

// What stands beside a page: one finding, or a check of a vault. The title that was clicked travels into it, Escape and a click
// beside it close it, and the focus goes back to what opened it.

import React, { useEffect, useLayoutEffect, useRef } from 'react'
import { cn } from '@/util/cn'
import { ENTER, reducedMotion } from '@/components/ui/arrive'
import { Leaves } from '@/components/ui/Leaves'
import { IconButton } from '@/components/ui/IconButton'
import { XmarkIcon } from '@/components/ui/icons'
import type { Origin } from '@/features/health/beside'

const TITLE_ID = 'health-inspector-title'

// The title that was clicked flies to its place in the panel: a copy above the page, so it isn't clipped by either end. The panel
// is read and used meanwhile. When the panel closes it flies back to its card, if that is still there.
const useTravel = (title: React.RefObject<HTMLElement | null>, panel: React.RefObject<HTMLElement | null>, origin: Origin | null) => {
  useLayoutEffect(() => {
    const to = title.current
    const box = panel.current
    if (!to || !box || !origin || reducedMotion()) return
    const slide = box.animate([{ transform: 'translateX(100%)' }, { transform: 'none' }], { duration: 280, easing: ENTER })
    // Measured where the panel ends up, not where it starts.
    slide.pause()
    slide.finish()
    const end = to.getBoundingClientRect()
    const size = Number.parseFloat(getComputedStyle(to).fontSize)
    slide.currentTime = 0
    slide.play()
    const at = (box: DOMRect, scale = 1) => ({ transform: `translate(${box.left}px, ${box.top}px) scale(${scale})` })
    // `width`: the title's own, measured while it stands in the page. Once the panel is gone it has none, and a copy without a
    // width sets its words one under another.
    const fly = (way: Keyframe[], duration: number, width: number, ...covers: Element[]) => {
      const copy = to.cloneNode(true) as HTMLElement
      copy.removeAttribute('id')
      copy.setAttribute('aria-hidden', 'true')
      copy.inert = true
      Object.assign(copy.style, { position: 'fixed', left: '0', top: '0', margin: '0', width: `${width}px`, zIndex: '55', pointerEvents: 'none', transformOrigin: '0 0' })
      copy.classList.remove('opacity-0')
      document.body.append(copy)
      for (const el of covers) el.classList.add('opacity-0')
      const land = () => {
        copy.remove()
        for (const el of covers) el.classList.remove('opacity-0')
      }
      copy.animate(way, { duration, easing: ENTER, fill: 'forwards' }).onfinish = land
      return land
    }
    const land = fly([at(origin.rect, origin.fontSize / size), at(end)], 320, to.offsetWidth, to)
    return () => {
      const from = to.getBoundingClientRect()
      const width = to.offsetWidth
      land()
      slide.cancel()
      // Only when the panel is really gone (development runs effects twice): then at most its picture is left, on its way out.
      queueMicrotask(() => {
        const card = origin.opener?.querySelector('[data-finding-title]')
        if (!card?.isConnected || (to.isConnected && !to.closest('[data-leaving]'))) return
        const home = card.getBoundingClientRect()
        if (home.bottom > 0 && home.top < window.innerHeight) fly([at(from), at(home, origin.fontSize / size)], 260, width, to, card)
      })
    }
    // Once, when the panel opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
}

export const SideHeading = ({ children }: { children: React.ReactNode }) => <h3 className="mb-2 text-xs font-medium tracking-wide text-fg-subtle uppercase">{children}</h3>

export const SidePanel = ({
  what,
  title: name,
  chip,
  lead,
  origin,
  footer,
  onClose,
  children,
  ...data
}: {
  // The line above it all: "Sync · Finding details".
  what: string
  title: string
  chip?: React.ReactNode
  // Below the title.
  lead?: React.ReactNode
  origin: Origin | null
  footer?: React.ReactNode
  onClose: () => void
  children?: React.ReactNode
  'data-testid': string
  'data-class'?: string
  'data-check'?: string
}) => {
  const panel = useRef<HTMLElement>(null)
  const title = useRef<HTMLHeadingElement>(null)
  const close = useRef(onClose)
  useEffect(() => {
    close.current = onClose
  })
  useTravel(title, panel, origin)

  useEffect(() => {
    panel.current?.focus({ preventScroll: true })
    // A dialog above the panel (Silence…, the palette) takes Escape first and says so.
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !event.defaultPrevented && !document.querySelector('[role="dialog"][data-state="open"]')) close.current()
    }
    window.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('keydown', onKey)
      const opener = origin?.opener
      if (opener) requestAnimationFrame(() => opener.isConnected && opener.focus({ preventScroll: true }))
    }
    // Once, when the panel opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  return (
    <>
      <div aria-hidden className="fixed inset-0 top-14 z-30 animate-fade-in cursor-default bg-bg/60 data-leaving:animate-fade-out" onClick={onClose} data-testid="inspector-backdrop">
        <Leaves here />
      </div>
      <aside
        ref={panel}
        role="dialog"
        aria-labelledby={TITLE_ID}
        tabIndex={-1}
        {...data}
        className={cn(
          'fixed right-0 bottom-0 z-[45] flex w-full flex-col border-line bg-bg-raised shadow-pop focus:outline-none data-leaving:animate-slide-out max-sm:inset-0 sm:top-14 sm:z-30 sm:w-[27.5rem] sm:border-l',
          !origin && 'animate-fade-in',
        )}>
        <div className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-line pr-3 pl-5 text-sm text-fg-muted">
          {what}
          <IconButton label="Close" icon={XmarkIcon} size="icon-sm" tooltip={false} onClick={onClose} />
        </div>
        <div className="cascade min-h-0 flex-1 space-y-5 overflow-y-auto px-5 py-5 scrollbar-thin">
          <div>
            {chip}
            <h2 ref={title} id={TITLE_ID} className={cn('text-xl leading-tight font-semibold tracking-tight text-fg', chip && 'mt-3')}>
              {name}
            </h2>
            {lead}
          </div>
          {children}
        </div>
        {footer ? <div className="shrink-0 border-t border-line px-5 py-3.5">{footer}</div> : null}
        <Leaves here />
      </aside>
    </>
  )
}
