'use client'

// What needs somebody: up to three findings, worst first, the rest behind a count. One that clears draws its check, says when,
// and then gives its space back.

import React, { useEffect, useState } from 'react'
import { cn } from '@/util/cn'
import { Button } from '@/components/ui/Button'
import { StatusIcon } from '@/components/ui/StatusIcon'
import { ChevronDownIcon, ChevronRightIcon } from '@/components/ui/icons'
import { formatDuration } from '@/lib/format'
import { severityTone, toneClasses } from '@/lib/tone'
import { FINDINGS_COPY as C } from '@/features/health/findings/copy'
import { limitText, momentText, openText, subjectGroups, subjectName, valueText, whyOf, windowText, type Why as WhyRaised } from '@/features/health/findings/evidence'
import { stateText, type Finding } from '@/features/health/findings/model'
import { FindingControls, type FindingActions } from '@/features/health/findings/useFindingActions'
import { withResolved, type Resolved } from '@/features/health/overview/resolved'
import { onPage, type HealthPage } from '@/features/health/pages'
import { useHealth } from '@/features/health/state'

export interface ResolvedFinding extends Resolved<Finding> {
  // Epoch seconds: the server's answer that no longer had it.
  at: number
}

const SHOWN = 3
const HOLD_MS = 3_400
const LEAVE_MS = 320

const DrawnCheck = () => (
  <svg viewBox="0 0 24 24" className="mt-0.5 size-5 shrink-0 text-ok" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
    <circle cx="12" cy="12" r="9" pathLength={1} strokeDasharray={1} className="origin-center -rotate-90 animate-draw" />
    <path d="M8 12.5l3 3 5-6" pathLength={1} strokeDasharray={1} className="animate-draw [animation-delay:260ms]" />
  </svg>
)

const ABOUT = 3

// The values a rule compared and what it is about, in a line each: enough to know why without opening the inspector.
const Why = ({ why }: { why: WhyRaised }) => {
  const groups = subjectGroups(why.subjects)
  // The server names the newest failures only, and counts them all.
  const rest = Math.max(why.subjects.length, why.evidence[0]?.metricKey === 'failed_24h' ? (why.evidence[0].value ?? 0) : 0) - groups.slice(0, ABOUT).flat().length
  if (!why.evidence.length && !why.subjects.length) return null
  return (
    <div className="mt-2 space-y-1.5 text-sm" data-testid="health-finding-why">
      {why.evidence.map((e, i) => (
        <p key={`${e.rule}-${i}`} className="text-fg-muted">
          {e.value === null ? null : <span className="mr-2 font-semibold text-fg tabular">{valueText(e.value, e.unit)}</span>}
          {[e.label.charAt(0).toLowerCase() + e.label.slice(1), windowText(e.windowSeconds)].filter(Boolean).join(' ')}
          {limitText(e) ? `, ${limitText(e)}` : null}
        </p>
      ))}
      {why.subjects.length ? (
        <ul className="space-y-0.5 text-fg-muted">
          {groups.slice(0, ABOUT).map((group, i) => (
            <li key={i}>
              <span className="font-medium text-fg">{group.map(subjectName).join(', ')}</span>
              {group[0].detail ? `: ${group[0].detail}` : null}
            </li>
          ))}
          {rest > 0 ? <li className="text-fg-subtle">and {rest} more</li> : null}
        </ul>
      ) : null}
    </div>
  )
}

const Card = ({
  finding,
  resolved,
  actions,
  detailed,
  onInspect,
  onGone,
}: {
  finding: Finding
  resolved: ResolvedFinding | null
  actions: FindingActions
  detailed: boolean
  onInspect: (finding: Finding, title: HTMLElement | null) => void
  onGone: () => void
}) => {
  const [leaving, setLeaving] = useState(false)
  const done = resolved !== null
  useEffect(() => {
    if (!done) {
      setLeaving(false)
      return
    }
    const leave = setTimeout(() => setLeaving(true), HOLD_MS)
    const gone = setTimeout(onGone, HOLD_MS + LEAVE_MS)
    return () => {
      clearTimeout(leave)
      clearTimeout(gone)
    }
    // Once per finding that cleared; onGone is a new function on every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [done])

  const tone = done ? 'ok' : severityTone(finding.severity)
  const title = finding.class_title || finding.title
  const why = whyOf(finding)
  const { openedAt } = why
  const inspect = (event: React.MouseEvent<HTMLElement>) =>
    onInspect(finding, event.currentTarget.closest('[data-finding]')?.querySelector<HTMLElement>('[data-finding-title]') ?? null)
  return (
    <li
      data-testid="health-finding"
      data-finding
      data-class={finding.class}
      data-state={done ? 'resolved' : finding.state}
      className={cn(
        'grid transition-[grid-template-rows,opacity] duration-slow ease-enter starting:grid-rows-[0fr] starting:opacity-0',
        leaving ? 'grid-rows-[0fr] opacity-0' : 'grid-rows-[1fr]',
      )}>
      <div className="min-h-0 overflow-hidden">
        <div className={cn('mb-2.5 flex items-start gap-3.5 rounded-card border px-4 py-3.5 transition-colors duration-long sm:px-5', toneClasses[tone].bg, toneClasses[tone].border)}>
          {done ? <DrawnCheck /> : <StatusIcon tone={tone} className="mt-0.5 size-5" label={finding.severity === 'error' ? 'Critical' : 'Warning'} />}
          <div className="min-w-0 flex-1">
            {done ? (
              <div role="status">
                <p className="font-semibold text-fg">{C.resolvedAt(momentText(resolved.at))}</p>
                <p className="mt-0.5 text-sm text-fg-muted">
                  {title}
                  {openedAt && resolved.at > openedAt ? `. It was open for ${formatDuration(resolved.at - openedAt)}.` : null}
                </p>
              </div>
            ) : (
              <div className="flex flex-col gap-x-6 gap-y-2.5 lg:flex-row lg:items-center">
                <div className="min-w-0 flex-1">
                  <button type="button" onClick={inspect} className="group block w-full text-left" aria-haspopup="dialog">
                    <span className="flex items-center gap-1.5">
                      <span data-finding-title className="font-semibold text-fg">
                        {title}
                      </span>
                      <ChevronRightIcon aria-hidden className="size-3.5 text-fg-subtle transition-transform group-hover:translate-x-0.5" />
                    </span>
                    <span className="mt-0.5 block text-sm text-fg-muted">{finding.message}</span>
                  </button>
                  {detailed ? <Why why={why} /> : null}
                  <p className="mt-1 text-xs text-fg-subtle empty:hidden" data-testid="health-finding-state">
                    {[openedAt ? openText(openedAt) : null, finding.state === 'active' ? null : stateText(finding)].filter(Boolean).join(' · ') || null}
                  </p>
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-1.5 max-lg:-ml-2.5 max-lg:has-[>a]:ml-0 empty:hidden">
                  <FindingControls finding={finding} actions={actions} />
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </li>
  )
}

// `page`: only what that page is about, each with the values behind it.
export const Attention = ({ page }: { page?: HealthPage }) => {
  const { lists, resolved: gone, dropResolved, unreachable, actions, inspect } = useHealth()
  const [all, setAll] = useState(false)
  // Nothing is told about a server that can't be asked.
  const attention = unreachable ? [] : (lists?.attention ?? []).filter(f => !page || onPage(page, f))
  const resolved = gone.filter(r => !page || onPage(page, r.finding))
  const items = withResolved(attention, resolved)
  if (!items.length) return null
  // One that just cleared is seen wherever it stood, and never pushes an open one out.
  let open = 0
  const shown = items.filter(item => item.resolved || all || ++open <= SHOWN)
  const more = attention.length - SHOWN
  return (
    <section id="health-attention" aria-label={C.attentionTitle}>
      <ul>
        {shown.map(({ key, finding, resolved: r }) => (
          <Card key={key} finding={finding} resolved={r} actions={actions} detailed={page !== undefined} onInspect={inspect} onGone={() => r && dropResolved(r)} />
        ))}
      </ul>
      {more > 0 ? (
        <Button variant="ghost" size="sm" aria-expanded={all} onClick={() => setAll(v => !v)}>
          <ChevronDownIcon aria-hidden className={cn('transition-transform', all && 'rotate-180')} />
          {all ? C.showFewer : C.showMore(more)}
        </Button>
      ) : null}
    </section>
  )
}
