'use client'

import dynamic from 'next/dynamic'
import { useStepUp } from '@/lib/stepUp'

// The Step-up dialog (#359) loads the first time a command asks for a step-up.
const StepUpDialog = dynamic(() => import('@/features/auth/stepup/StepUpDialog').then(m => m.StepUpDialog), { ssr: false })

export const StepUpMount = () => {
  const prompt = useStepUp(state => state.prompt)
  // Keyed by the prompt: each one starts its own ceremony.
  return prompt ? <StepUpDialog key={prompt.id} /> : null
}
