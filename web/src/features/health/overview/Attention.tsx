'use client'

import React from 'react'
import type { Finding } from '@/features/health/findings/model'
import { FindingList } from '@/features/health/overview/FindingList'
import { onPage, type HealthPage } from '@/features/health/pages'
import { useHealth } from '@/features/health/state'

// What needs somebody. `page`: only what that page is about.
export const Attention = ({ page, detail }: { page?: HealthPage; detail?: React.ComponentType<{ finding: Finding }> }) => {
  const { lists, resolved, dropResolved, asOf, actions, inspect } = useHealth()
  return (
    <FindingList
      attention={(lists?.attention ?? []).filter(f => !page || onPage(page, f))}
      resolved={resolved.filter(r => !page || onPage(page, r.finding))}
      dropResolved={dropResolved}
      asOf={asOf}
      actions={actions}
      inspect={inspect}
      detail={detail}
    />
  )
}
