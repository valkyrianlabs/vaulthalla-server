'use client'

// One finding, beside the overview: what and since when, the rule and its values, a chart of the metric, what it is about, what
// can be done, and the actions. What the server didn't send has no heading and no sentence.

import React, { useEffect, useLayoutEffect, useMemo, useRef } from 'react'
import Link from 'next/link'
import { cn } from '@/util/cn'
import { Leaves } from '@/components/ui/Leaves'
import { IconButton } from '@/components/ui/IconButton'
import { StatusChip } from '@/components/ui/StatusChip'
import { ChevronRightIcon, CircleCheckIcon, XmarkIcon } from '@/components/ui/icons'
import { CommandCopy } from '@/features/vaults/CommandCopy'
import { TimeSeriesChart } from '@/features/health/charts'
import { FINDINGS_COPY } from '@/features/health/findings/copy'
import { LATER_COPY as C } from '@/features/health/findings/laterCopy'
import { limitText, subjectGroups, subjectHref, subjectName, valueText, whyOf, windowText } from '@/features/health/findings/evidence'
import { momentText, openText } from '@/features/health/findings/when'
import { stateText, type Finding, type HealthFindings } from '@/features/health/findings/model'
import { FindingControls, type FindingActions } from '@/features/health/findings/useFindingActions'
import { ENTER, reducedMotion } from '@/components/ui/arrive'
import { metricDisplay, metricOf, type Overview } from '@/features/health/model'
import { CHECKS, checkIdOf } from '@/features/health/overview/checks'
import { RollingText } from '@/components/ui/RollingText'
import { useHealth } from '@/features/health/state'
import { useVaultLinks } from '@/features/health/vaultLinks'
import { trendFor } from '@/features/health/trends/find'
import { DAY_SECONDS, type DayTrends } from '@/features/health/trends/series'

export interface Origin {
  // Where the title stood when the finding was opened, and its size.
  rect: DOMRect
  fontSize: number
  // What was clicked: the focus goes back to it.
  opener: HTMLElement | null
}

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

const Heading = ({ children }: { children: React.ReactNode }) => <h3 className="mb-2 text-xs font-medium tracking-wide text-fg-subtle uppercase">{children}</h3>

const Body = ({
  finding,
  health,
  overview,
  trends,
  trendsPending,
}: {
  finding: Finding
  health: HealthFindings
  overview: Overview | undefined
  trends: DayTrends | undefined
  trendsPending: boolean
}) => {
  const why = whyOf(finding, health.catalog?.find(c => c.class === finding.class))
  // Without evidence, the card's own reading of the metric the finding names.
  const metric = why.evidence.length || !finding.metric_key ? undefined : metricOf(overview?.cards.find(c => c.id === finding.card_id), finding.metric_key)
  const reading = metric ? metricDisplay(metric) : null
  const lead = why.evidence.find(e => trendFor(trends, finding.card_id, e.metricKey, e.unit))
  const until = trends?.until
  // The whole day, also where the series is younger: it says "Last 24 hours".
  const day = useMemo<[number, number] | undefined>(() => (until === undefined ? undefined : [until - DAY_SECONDS, until]), [until])
  const trend = trendFor(trends, finding.card_id, lead?.metricKey ?? finding.metric_key, lead?.unit)
  // A limit on a day's total has no place on bars of half an hour.
  const limit = lead && trend && !trend.counts && lead.unit === trend.unit ? limitText(lead) : null
  const tone = finding.severity === 'error' ? 'danger' : 'warn'
  const { explore } = useHealth()
  const opens = useVaultLinks(why.subjects.some(s => s.kind === 'vault'))
  return (
    <>
      {why.evidence.length || reading ? (
        <dl className="space-y-2" data-testid="inspector-evidence">
          {why.evidence.map((e, i) => (
            <div key={`${e.rule}-${i}`} className="rounded-control bg-surface-2 px-3.5 py-3">
              <dt className="text-xs text-fg-subtle">{[e.label, windowText(e.windowSeconds)].filter(Boolean).join(' ')}</dt>
              <dd className="mt-0.5 flex flex-wrap items-baseline gap-x-2.5">
                {e.value === null ? null : <RollingText text={valueText(e.value, e.unit)} className="text-xl font-semibold text-fg" />}
                {limitText(e) ? <span className="text-sm text-fg-muted">{limitText(e)}</span> : null}
              </dd>
            </div>
          ))}
          {metric && reading ? (
            <div className="rounded-control bg-surface-2 px-3.5 py-3">
              <dt className="text-xs text-fg-subtle">{metric.label}</dt>
              <dd className="mt-0.5">
                <RollingText text={reading} className="text-xl font-semibold text-fg" />
              </dd>
            </div>
          ) : null}
        </dl>
      ) : null}

      {trend ? (
        <figure className="rounded-card border border-line px-3 pt-3 pb-1.5" data-testid="inspector-chart">
          <figcaption className="mb-1.5 flex items-baseline justify-between gap-3 text-xs text-fg-subtle">
            <button type="button" aria-haspopup="dialog" className="group flex min-w-0 cursor-zoom-in items-center gap-1.5 text-left text-sm font-medium text-fg" onClick={() => explore(trend.key)}>
              <span className="truncate">{trend.label}</span>
              <ChevronRightIcon aria-hidden className="size-3 shrink-0 transition-transform group-hover:translate-x-0.5" />
            </button>
            <span className="shrink-0">{C.lastDay}</span>
          </figcaption>
          <TimeSeriesChart
            points={trend.points}
            name={trend.label}
            unit={trend.unit}
            height={180}
            label={`${trend.label}, last 24 hours`}
            span={day}
            bars={trend.counts}
            draw
            limit={limit && lead?.threshold != null ? { value: lead.threshold, label: limit, tone } : undefined}
            mark={why.openedAt ? { t: why.openedAt, label: `opened ${momentText(why.openedAt)}` } : undefined}
          />
        </figure>
      ) : trendsPending && finding.metric_key ? (
        <div aria-hidden className="skeleton h-[214px] rounded-card" />
      ) : null}

      {why.subjects.length ? (
        <section>
          <Heading>{C.about}</Heading>
          <ul className="divide-y divide-line border-y border-line text-sm" data-testid="inspector-subjects">
            {subjectGroups(why.subjects).map((group, i) => {
              const { at, detail } = group[0]
              return (
                <li key={i} className="py-2">
                  <div className="flex items-baseline justify-between gap-3">
                    <span className="flex min-w-0 flex-wrap gap-x-3">
                      {group.map(s => {
                        const href = s.kind !== 'vault' || opens(Number(s.id), s.reason === 'sync_failed') ? subjectHref(s) : null
                        return href ? (
                          <Link key={s.id} href={href} aria-label={s.recordId ? C.openFailure(subjectName(s), s.at ? momentText(s.at) : null) : undefined} className="max-w-full truncate font-medium text-accent-text hover:underline">
                            {subjectName(s)}
                          </Link>
                        ) : (
                          <span key={s.id} className="max-w-full truncate font-medium text-fg">
                            {subjectName(s)}
                          </span>
                        )
                      })}
                    </span>
                    {at ? <span className="shrink-0 text-xs text-fg-subtle tabular">{momentText(at)}</span> : null}
                  </div>
                  {detail ? <p className="mt-0.5 break-words text-fg-muted">{detail}</p> : null}
                </li>
              )
            })}
          </ul>
        </section>
      ) : null}

      {why.explanation?.meaning ? <p className="text-sm text-fg-muted">{why.explanation.meaning}</p> : null}
      {(
        [
          [C.causes, why.explanation?.causes],
          [C.whatYouCanDo, why.explanation?.steps],
        ] as const
      ).map(([title, lines]) =>
        lines?.length ? (
          <section key={title}>
            <Heading>{title}</Heading>
            <ul className="list-disc space-y-1 pl-4 text-sm text-fg-muted marker:text-fg-faint">
              {lines.map(line => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          </section>
        ) : null,
      )}
      {why.shell.length ? (
        <section>
          <Heading>{C.onTheServer}</Heading>
          <ul className="space-y-2.5">
            {why.shell.map(({ label, line }) => (
              <li key={line}>
                {label ? <p className="text-sm text-fg-muted">{label}</p> : null}
                <CommandCopy label={`Copy: ${label || line}`} command={line} />
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </>
  )
}

export default function Inspector({
  cls,
  finding,
  health,
  overview,
  trends,
  trendsPending,
  actions,
  origin,
  onClose,
}: {
  // The class in the address, for one that isn't raised (any more).
  cls: string
  finding: Finding | undefined
  health: HealthFindings
  overview: Overview | undefined
  trends: DayTrends | undefined
  trendsPending: boolean
  actions: FindingActions
  origin: Origin | null
  onClose: () => void
}) {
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

  const check = finding ? CHECKS.find(c => c.id === checkIdOf(finding))?.name : undefined
  const { openedAt, openedOften } = whyOf(finding ?? {})
  const name = finding ? finding.class_title || finding.title : (health.catalog?.find(c => c.class === cls)?.title ?? cls)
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
        data-testid="health-inspector"
        data-class={cls}
        className={cn(
          'fixed right-0 bottom-0 z-[45] flex w-full flex-col border-line bg-bg-raised shadow-pop focus:outline-none data-leaving:animate-slide-out max-sm:inset-0 sm:top-14 sm:z-30 sm:w-[27.5rem] sm:border-l',
          !origin && 'animate-fade-in',
        )}>
        <div className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-line pr-3 pl-5 text-sm text-fg-muted">
          {[check, C.inspectorTitle].filter(Boolean).join(' · ')}
          <IconButton label={C.close} icon={XmarkIcon} size="icon-sm" tooltip={false} onClick={onClose} />
        </div>
        <div className="cascade min-h-0 flex-1 space-y-5 overflow-y-auto px-5 py-5 scrollbar-thin">
          <div>
            {finding ? <StatusChip key={finding.severity} state={finding.severity === 'error' ? 'critical' : 'warning'} /> : null}
            <h2 ref={title} id={TITLE_ID} className={cn('text-xl leading-tight font-semibold tracking-tight text-fg', finding && 'mt-3')}>
              {name}
            </h2>
            {finding ? (
              <>
                <p className="mt-1.5 text-sm text-fg-muted">{finding.message}</p>
                {openedAt ? <p className="mt-1 text-xs text-fg-subtle">{[openText(openedAt), openedOften !== null && openedOften > 1 ? C.openedOften(openedOften) : null].filter(Boolean).join(' · ')}</p> : null}
              </>
            ) : (
              <p role="status" className="mt-2 flex items-center gap-2 text-sm text-fg-muted">
                <CircleCheckIcon aria-hidden className="size-4 text-ok" />
                {C.goneBody}
              </p>
            )}
          </div>
          {finding ? <Body finding={finding} health={health} overview={overview} trends={trends} trendsPending={trendsPending} /> : null}
        </div>
        {finding ? (
          <div className="shrink-0 border-t border-line px-5 py-3.5">
            {finding.state === 'active' ? null : <p className="mb-2 text-xs text-fg-subtle">{stateText(finding)}</p>}
            {finding.state !== 'active' && finding.mark?.note ? <p className="mb-2 text-xs break-words whitespace-pre-line text-fg-subtle">{FINDINGS_COPY.note(finding.mark.note)}</p> : null}
            <div className="flex flex-wrap items-center gap-1.5 empty:hidden [&>a]:w-full [&>a]:justify-between">
              <FindingControls finding={finding} actions={actions} />
            </div>
            <p className="mt-2 font-mono text-[11px] text-fg-faint select-all">{finding.class}</p>
          </div>
        ) : null}
        <Leaves here />
      </aside>
    </>
  )
}
