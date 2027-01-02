'use client'

// One finding, beside the page: what and since when, the rule and its values, a chart of the metric, what it is about, what
// can be done, and the actions. What the server didn't send has no heading and no sentence.

import React, { useMemo } from 'react'
import dynamic from 'next/dynamic'
import Link from 'next/link'
import { StatusChip } from '@/components/ui/StatusChip'
import { ChevronRightIcon, CircleCheckIcon } from '@/components/ui/icons'
import { useHelloCapability } from '@/lib/hello'
import { CommandCopy } from '@/features/vaults/CommandCopy'
import { TimeSeriesChart } from '@/features/health/charts'
import { failureOf } from '@/features/health/failure'
import { FailureSaid } from '@/features/health/FailureSaid'
import { FINDINGS_COPY } from '@/features/health/findings/copy'
import { LATER_COPY as C } from '@/features/health/findings/laterCopy'
import { limitText, subjectGroups, subjectHref, subjectName, valueText, whyOf, windowText } from '@/features/health/findings/evidence'
import { momentText, openText } from '@/features/health/findings/when'
import { stateText, titleOf, type Finding, type HealthFindings } from '@/features/health/findings/model'
import { FindingControls, type FindingActions } from '@/features/health/findings/useFindingActions'
import { metricDisplay, metricOf, type Overview } from '@/features/health/model'
import type { Origin } from '@/features/health/beside'
import { SideHeading, SidePanel } from '@/features/health/overview/SidePanel'
import { CHECKS, checkIdOf } from '@/features/health/overview/checks'
import { RollingText } from '@/components/ui/RollingText'
import { useVaultLinks } from '@/features/health/vaultLinks'
import { Remedies } from '@/features/health/remedies'
import { BEFORE_SECONDS, beforeOpening } from '@/features/health/trends/moments'
import { Happened, useEvents } from '@/features/health/trends/Happened'
import { trendFor } from '@/features/health/trends/find'
import { DAY_SECONDS, type DayTrends } from '@/features/health/trends/series'

// What is most likely behind it (capability diag.likely). Apart: the vault's page shows findings, too.
const Likely = dynamic(() => import('@/features/health/likely/Likely'))

// What happened in the hour before it opened (capability health.evidence). Asked once, when somebody looks at the finding.
const Around = ({ finding, openedAt, health }: { finding: Finding; openedAt: number; health: HealthFindings }) => {
  const capable = useHelloCapability('health.evidence')
  const events = useEvents(['before', finding.class, finding.subject, openedAt], openedAt - BEFORE_SECONDS, openedAt + 1)
  const before = useMemo(() => (events.data ? beforeOpening(finding, openedAt, events.data) : null), [events.data, finding, openedAt])
  const opensVault = useVaultLinks(before?.moments.some(m => m.run) ?? false)
  if (!capable || events.isError) return null
  return (
    <section data-testid="inspector-around">
      <SideHeading>{C.around}</SideHeading>
      {before ? (
        <>
          {before.moments.length ? null : <p className="text-sm text-fg-muted">{C.nothingAround}</p>}
          <Happened moments={before.moments} hidesChanges={before.hidesChanges} open={new Set(health.findings.map(f => f.class))} opens={run => opensVault(run.vault, true)} />
        </>
      ) : (
        <div aria-hidden className="skeleton h-9 rounded-control" />
      )}
    </section>
  )
}

const Body = ({
  finding,
  health,
  overview,
  trends,
  trendsPending,
  explore,
}: {
  finding: Finding
  health: HealthFindings
  overview: Overview | undefined
  trends: DayTrends | undefined
  trendsPending: boolean
  explore: (trend: string) => void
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

      {(finding as { likely?: unknown }).likely ? <Likely finding={finding} /> : null}
      <Remedies finding={finding} cls={finding.class} health={health} />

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
          <SideHeading>{C.about}</SideHeading>
          <ul className="divide-y divide-line border-y border-line text-sm" data-testid="inspector-subjects">
            {subjectGroups(why.subjects).map((group, i) => {
              const { at, detail } = group[0]
              const failure = failureOf(group[0].failure)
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
                  {failure ? (
                    <div className="mt-0.5 text-fg-muted">
                      <FailureSaid failure={failure} line={detail} />
                    </div>
                  ) : detail ? (
                    <p className="mt-0.5 break-words text-fg-muted">{detail}</p>
                  ) : null}
                </li>
              )
            })}
          </ul>
        </section>
      ) : null}

      {why.openedAt ? <Around finding={finding} openedAt={why.openedAt} health={health} /> : null}
      {why.explanation?.meaning ? <p className="text-sm text-fg-muted">{why.explanation.meaning}</p> : null}
      {(
        [
          [C.causes, why.explanation?.causes],
          [C.whatYouCanDo, why.explanation?.steps],
        ] as const
      ).map(([title, lines]) =>
        lines?.length ? (
          <section key={title}>
            <SideHeading>{title}</SideHeading>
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
          <SideHeading>{C.onTheServer}</SideHeading>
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
  explore,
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
  // Opens a metric large.
  explore: (trend: string) => void
  origin: Origin | null
  onClose: () => void
}) {
  const check = finding ? CHECKS.find(c => c.id === checkIdOf(finding))?.name : undefined
  const { openedAt, openedOften } = whyOf(finding ?? {})
  const name = finding ? titleOf(finding) : (health.catalog?.find(c => c.class === cls)?.title ?? cls)
  return (
    <SidePanel
      what={[check, C.inspectorTitle].filter(Boolean).join(' · ')}
      title={name}
      chip={finding ? <StatusChip key={finding.severity} state={finding.severity === 'error' ? 'critical' : 'warning'} /> : null}
      lead={
        finding ? (
          <>
            <p className="mt-1.5 text-sm text-fg-muted">{finding.message}</p>
            {openedAt ? <p className="mt-1 text-xs text-fg-subtle">{[openText(openedAt), openedOften !== null && openedOften > 1 ? C.openedOften(openedOften) : null].filter(Boolean).join(' · ')}</p> : null}
          </>
        ) : (
          <p role="status" className="mt-2 flex items-center gap-2 text-sm text-fg-muted">
            <CircleCheckIcon aria-hidden className="size-4 text-ok" />
            {C.goneBody}
          </p>
        )
      }
      origin={origin}
      onClose={onClose}
      data-testid="health-inspector"
      data-class={cls}
      footer={
        finding ? (
          <>
            {finding.state === 'active' ? null : <p className="mb-2 text-xs text-fg-subtle">{stateText(finding)}</p>}
            {finding.state !== 'active' && finding.mark?.note ? <p className="mb-2 text-xs break-words whitespace-pre-line text-fg-subtle">{FINDINGS_COPY.note(finding.mark.note)}</p> : null}
            <div className="flex flex-wrap items-center gap-1.5 empty:hidden [&>a]:w-full [&>a]:justify-between">
              <FindingControls finding={finding} actions={actions} />
            </div>
            <p className="mt-2 font-mono text-[11px] text-fg-faint select-all">{finding.class}</p>
          </>
        ) : null
      }>
      {finding ? <Body finding={finding} health={health} overview={overview} trends={trends} trendsPending={trendsPending} explore={explore} /> : <Remedies finding={undefined} cls={cls} health={health} />}
    </SidePanel>
  )
}
