import React from 'react'
import { Badge } from '@/components/ui/Badge'
import { HEALTH_TONE, HEALTH_WORD, type HealthState } from '@/components/ui/healthState'
import { CircleDottedIcon } from '@/components/ui/icons'

// A state in one word with its icon. `healthState` turns what the backend reported into one of the five.
export const StatusChip = ({ state, className, title }: { state: HealthState; className?: string; title?: string }) => (
  <Badge tone={HEALTH_TONE[state]} icon={state === 'idle' ? CircleDottedIcon : undefined} className={className} title={title}>
    {HEALTH_WORD[state]}
  </Badge>
)
