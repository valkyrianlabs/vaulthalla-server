import type React from 'react'
import { ArrowsRotateIcon, BanIcon, CircleCheckIcon, CircleXmarkIcon, ClockAlertIcon, ClockIcon, PauseCircleIcon } from '@/components/ui/icons'
import type { RunState } from '@/features/vaults/sync/runs/model'

// One for each state, no two alike. A module of its own: exported from RunStrip for RunDetails, it made the bundler split a chunk every
// route loads, which put /health over its budget.
export const RUN_ICON: Record<RunState, React.ComponentType<React.SVGProps<SVGSVGElement>>> = {
  success: CircleCheckIcon,
  error: CircleXmarkIcon,
  stalled: PauseCircleIcon,
  cancelled: BanIcon,
  running: ArrowsRotateIcon,
  pending: ClockIcon,
  silent: ClockAlertIcon,
}
