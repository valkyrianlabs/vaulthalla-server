import { Suspense } from 'react'
import type { Metadata } from 'next'
import { NewCredentialPage } from '@/features/credentials/CredentialForm'

export const metadata: Metadata = { title: 'Add provider credential' }

export default function Page() {
  // The form reads ?vault=<id>: the vault it goes back to.
  return (
    <Suspense>
      <NewCredentialPage />
    </Suspense>
  )
}
