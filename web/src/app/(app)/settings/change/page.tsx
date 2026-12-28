import type { Metadata } from 'next'
import { StepByStep } from '@/features/settings/change/StepByStep'

export const metadata: Metadata = { title: 'Change a setting' }

export default function Page() {
  return <StepByStep />
}
