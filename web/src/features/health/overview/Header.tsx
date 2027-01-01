'use client'

import React, { useEffect, useRef, useState } from 'react'
import dynamic from 'next/dynamic'
import NextImage from 'next/image'
import { cn } from '@/util/cn'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { HEALTH_TONE } from '@/components/ui/healthState'
import { CircleDottedIcon } from '@/components/ui/icons'
import { reducedMotion } from '@/components/ui/arrive'
import { usePageVisible } from '@/features/health/hooks'
import type { Headline } from '@/features/health/overview/checks'
import Gate from '@/public/midnight-gate.webp'

const LivingGate = dynamic(() => import('@/features/health/overview/LivingGate'), { ssr: false })

// How much of the header goes away on scroll. Its heights are --hero and --hero-bar on the element.
const TRAVEL = 112

// One element's --p follows the scroll from 0 (whole) to 1 (a bar): the title shrinks and the art drifts by it.
const useCollapse = () => {
  const ref = useRef<HTMLElement>(null)
  useEffect(() => {
    let frame = 0
    const still = reducedMotion()
    const apply = () => {
      frame = 0
      const p = Math.min(1, Math.max(0, window.scrollY / TRAVEL))
      ref.current?.style.setProperty('--p', still ? String(Math.floor(p)) : p.toFixed(3))
    }
    const onScroll = () => {
      frame ||= requestAnimationFrame(apply)
    }
    apply()
    window.addEventListener('scroll', onScroll, { passive: true })
    return () => {
      window.removeEventListener('scroll', onScroll)
      cancelAnimationFrame(frame)
    }
  }, [])
  return ref
}

// After the page stands and the browser has nothing better to do.
const useSettled = () => {
  const [settled, setSettled] = useState(false)
  useEffect(() => {
    const done = () => setSettled(true)
    // Safari has no idle callback.
    if (!('requestIdleCallback' in window)) {
      const timer = setTimeout(done, 600)
      return () => clearTimeout(timer)
    }
    const id = requestIdleCallback(done, { timeout: 2_000 })
    return () => cancelIdleCallback(id)
  }, [])
  return settled
}

// Light runs around the gate's ring once when the server is well, after it was anything else: not known yet, in trouble, out of
// reach. So it does when the server answers again, whatever it says then. Returns which time it is; 0: not yet.
const useSweep = (state: string | null, reachable: boolean) => {
  const [seen, setSeen] = useState({ state, reachable, turn: 0 })
  if (seen.state !== state || seen.reachable !== reachable) {
    const again = reachable && !seen.reachable
    const well = reachable && state === 'healthy' && seen.state !== null && seen.state !== 'healthy'
    setSeen({ state, reachable, turn: seen.turn + (again || well ? 1 : 0) })
  }
  return seen.turn
}

// The page's one loop in the text: these readings are being kept up to date right now.
const LiveMarker = ({ live, note }: { live: boolean; note: string | null }) => {
  const visible = usePageVisible()
  if (!live && !note) return null
  return (
    <span className="inline-flex items-center gap-2" data-testid="health-live" data-live={live}>
      {live ? (
        <span aria-hidden className="relative size-1.5 rounded-full bg-ok">
          {visible ? <span className="absolute -inset-1 animate-live rounded-full border border-ok opacity-0" /> : null}
        </span>
      ) : null}
      {live ? 'Live' : note}
    </span>
  )
}

export const Header = ({
  name,
  headline,
  version,
  uptime,
  live,
  note,
  dimmed,
}: {
  // The page, where it isn't the overview of all of them.
  name: string | null
  // null: not known yet.
  headline: Headline | null
  version: string | null
  uptime: string | null
  live: boolean
  // In place of "Live": how old the readings are.
  note: string | null
  dimmed: boolean
}) => {
  const ref = useCollapse()
  const settled = useSettled()
  const sweep = useSweep(headline?.state ?? null, !dimmed)
  const facts = [uptime && `Up ${uptime}`, version && `Version ${version}`].filter(Boolean)
  return (
    <header
      ref={ref}
      data-testid="health-header"
      data-state={headline?.state ?? 'loading'}
      className="sticky top-[calc(3.5rem+var(--hero-bar)-var(--hero))] z-20 -mx-4 h-(--hero) overflow-hidden [--hero-bar:4rem] [--hero:11rem] sm:-mx-6 lg:-mx-8">
      <div aria-hidden className="absolute inset-0 border-b border-line bg-bg" style={{ opacity: 'var(--p, 0)' }} />
      <div
        aria-hidden
        className={cn('absolute inset-0 transition-[filter,opacity] duration-long ease-enter', dimmed ? 'opacity-60 brightness-50 grayscale' : 'max-sm:opacity-60')}>
        {/* The picture and the light over it move, fade and are masked as one. */}
        <div
          className="absolute top-0 right-0 aspect-[3/1] h-full animate-fade-in [mask-composite:intersect] [mask-image:linear-gradient(90deg,transparent_8%,#000_62%),linear-gradient(0deg,transparent,#000_55%)] max-sm:[mask-image:linear-gradient(90deg,transparent,#000_70%),linear-gradient(0deg,transparent_25%,#000_80%)]"
          style={{ transform: 'translateY(calc(var(--p, 0) * 2.25rem)) scale(1.04)', transformOrigin: '78% 47%', opacity: 'calc(1 - var(--p, 0) * 0.65)' }}>
          <NextImage src={Gate} alt="" priority unoptimized className="h-full w-full max-w-none" />
          {sweep ? (
            <span
              key={sweep}
              data-testid="gate-sweep"
              className="absolute top-[46.1%] left-[78.05%] aspect-square w-[15.5%] -translate-1/2 animate-sweep rounded-full opacity-0 [background:conic-gradient(transparent_0_290deg,var(--accent-text)_350deg,transparent)] [mask-image:radial-gradient(closest-side,transparent_74%,#000_78%,#000_88%,transparent_92%)]"
            />
          ) : null}
          {settled ? <LivingGate src={Gate.src} state={headline?.state ?? null} reachable={!dimmed} /> : null}
        </div>
      </div>
      <div className="absolute inset-x-4 bottom-0 flex h-(--hero) flex-col justify-end pb-5 sm:inset-x-6 lg:inset-x-8" style={{ paddingBottom: 'calc(1.25rem - var(--p, 0) * 0.1rem)' }}>
        {name ? (
          <p aria-hidden className="mb-1 pl-10 text-sm font-medium text-accent-text" style={{ opacity: 'calc(1 - var(--p, 0) * 2)' }}>
            {name}
          </p>
        ) : null}
        <div className="flex items-center gap-3" style={{ transform: 'translateY(calc(var(--p, 0) * 1.5rem))' }}>
          {headline ? (
            <span key={headline.state} className="animate-pop-in">
              {headline.state === 'idle' ? <CircleDottedIcon aria-hidden className="size-7" /> : <StatusIcon tone={HEALTH_TONE[headline.state]} className="size-7" />}
            </span>
          ) : (
            <span aria-hidden className="skeleton size-7 rounded-full" />
          )}
          <h1 className="font-semibold tracking-tight text-fg" style={{ fontSize: 'calc(1.875rem - var(--p, 0) * 0.625rem)', lineHeight: 1.2 }}>
            <span className="sr-only">{name ?? 'Health'}: </span>
            {headline ? (
              <span key={headline.title} className="animate-fade-in">
                {headline.title}
              </span>
            ) : (
              <>
                <span className="sr-only">loading</span>
                <span aria-hidden className="skeleton block h-8 w-56" />
              </>
            )}
          </h1>
        </div>
        <div className="mt-2 flex min-h-5 flex-wrap items-center gap-x-5 gap-y-1 text-sm text-fg-muted" style={{ opacity: 'calc(1 - var(--p, 0) * 2)' }}>
          {headline?.detail ? <span>{headline.detail}</span> : null}
          {facts.map(fact => (
            <span key={fact} className="tabular">
              {fact}
            </span>
          ))}
          <LiveMarker live={live} note={note} />
        </div>
      </div>
    </header>
  )
}
