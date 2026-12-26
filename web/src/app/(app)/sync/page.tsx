import type { Metadata } from 'next'
import { SyncPage } from '@/features/vaults/progress/SyncPage'

export const metadata: Metadata = { title: 'Sync' }

export default function Page() {
  return <SyncPage />
}
