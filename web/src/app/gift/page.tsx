import type { Metadata } from 'next'
import { Suspense } from 'react'
import { NAME } from '@/features/packages/name'
import { RecipientPage } from '@/features/packages/RecipientPage'

export const metadata: Metadata = { title: `A ${NAME.one} for you`, robots: { index: false, follow: false } }

export default function Page() {
  return (
    <Suspense>
      <RecipientPage />
    </Suspense>
  )
}
