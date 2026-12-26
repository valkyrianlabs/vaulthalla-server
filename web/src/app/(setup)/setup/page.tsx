import React, { Suspense } from 'react'
import type { Metadata } from 'next'
import { SetupGuidePage } from '@/features/setup/SetupGuidePage'

export const metadata: Metadata = { title: 'Setup guide' }

export default function Page() {
  return (
    <Suspense>
      <SetupGuidePage />
    </Suspense>
  )
}
