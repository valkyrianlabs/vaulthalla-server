'use client'

import React from 'react'
import { useWs } from '@/lib/query'
import { EmptyState, QueryState } from '@/components/ui/State'
import { useIsSuperAdmin } from '@/features/cost/queries'
import type { JsonObject } from '@/features/settings/patch'

// The settings, for super admins.
export const SettingsGate = ({ children }: { children: (settings: JsonObject) => React.ReactNode }) => {
  const allowed = useIsSuperAdmin()
  const query = useWs('settings.get', null, {
    enabled: allowed,
    staleTime: Infinity,
    select: data => data.settings as unknown as JsonObject,
  })
  if (!allowed)
    return (
      <EmptyState
        className="panel"
        title="You don't have access to this"
        description="Server settings are managed by super admins."
      />
    )
  return <QueryState query={query}>{children}</QueryState>
}
