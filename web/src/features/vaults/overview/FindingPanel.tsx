'use client'

import React from 'react'
import { useRouter } from 'next/navigation'
import type { Origin } from '@/features/health/beside'
import type { Finding, HealthFindings } from '@/features/health/findings/model'
import type { FindingActions } from '@/features/health/findings/useFindingActions'
import { useTrends } from '@/features/health/hooks'
import Inspector from '@/features/health/overview/Inspector'

// What Health found about this vault, beside the vault's page: Health's own panel. `name`: the finding's key in the address.
export default function FindingPanel({ name, finding, health, actions, origin, onClose }: { name: string; finding: Finding | undefined; health: HealthFindings; actions: FindingActions; origin: Origin | null; onClose: () => void }) {
  const trends = useTrends()
  const router = useRouter()
  return (
    <Inspector
      cls={finding?.class ?? name.split('|')[0]}
      finding={finding}
      health={health}
      overview={undefined}
      trends={trends.data}
      trendsPending={trends.isPending}
      actions={actions}
      explore={trend => router.push(`/health?trend=${encodeURIComponent(trend)}`)}
      origin={origin}
      onClose={onClose}
    />
  )
}
