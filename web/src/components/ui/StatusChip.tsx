import React from 'react'
import { Badge } from '@/components/ui/Badge'
import { HEALTH_TONE, HEALTH_WORD, type HealthState } from '@/components/ui/healthState'
import { CircleDottedIcon } from '@/components/ui/icons'

// A state in one word with its icon. `healthState` turns what the backend reported into one of the five. `word` replaces the
// state's own where that would claim more than is known.
export const StatusChip = ({ state, word, className, title }: { state: HealthState; word?: string | null; className?: string; title?: string }) => (
  <Badge tone={HEALTH_TONE[state]} icon={state === 'idle' ? CircleDottedIcon : undefined} className={className} title={title}>
    {word ?? HEALTH_WORD[state]}
  </Badge>
)
