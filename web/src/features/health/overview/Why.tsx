'use client'

import React from 'react'
import { limitText, subjectGroups, subjectName, valueText, whyOf, windowText } from '@/features/health/findings/evidence'
import type { Finding } from '@/features/health/findings/model'

const ABOUT = 3

// The values a rule compared and what it is about, in a line each: enough to know why without opening the inspector.
export const Why = ({ finding }: { finding: Finding }) => {
  const why = whyOf(finding)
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
