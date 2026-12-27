import React from 'react'
import { Providers } from '@/components/Providers'
import { SessionGate } from '@/components/shell/SessionGate'
import { StepUpMount } from '@/components/shell/StepUpMount'

// Signed in, but without the console's sidebar and top bar.
export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <Providers>
      <SessionGate>
        {children}
        <StepUpMount />
      </SessionGate>
    </Providers>
  )
}
