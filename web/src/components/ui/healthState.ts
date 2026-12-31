import type { Tone } from '../../lib/tone.ts'

// The five states an operator can act on (StatusChip). "Info" is not one of them.
export const HEALTH_STATES = ['healthy', 'idle', 'warning', 'critical', 'unknown'] as const
export type HealthState = (typeof HEALTH_STATES)[number]

export const HEALTH_WORD: Record<HealthState, string> = {
  healthy: 'Healthy',
  idle: 'Idle',
  warning: 'Warning',
  critical: 'Critical',
  unknown: 'Unknown',
}

export const HEALTH_TONE: Record<HealthState, Tone> = {
  healthy: 'ok',
  idle: 'neutral',
  warning: 'warn',
  critical: 'danger',
  unknown: 'unknown',
}

// A state the backend named. Its severity "error" is Critical; anything else it doesn't recognise, "info" included, is
// Unknown and never Healthy: a caller that knows better passes the state itself.
export const healthState = (reported: string | null | undefined): HealthState =>
  reported === 'error' ? 'critical' : (HEALTH_STATES.find(state => state === reported) ?? 'unknown')
