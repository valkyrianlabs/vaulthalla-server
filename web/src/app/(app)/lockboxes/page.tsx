import type { Metadata } from 'next'
import { LockboxesPage } from '@/features/lockboxes/LockboxesPage'

export const metadata: Metadata = { title: 'Lockboxes' }

export default function Page() {
  return <LockboxesPage />
}
