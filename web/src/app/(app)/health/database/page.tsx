import type { Metadata } from 'next'
import { DatabasePage } from '@/features/health/DatabasePage'

export const metadata: Metadata = { title: 'Database · Health' }

export default function Page() {
  return <DatabasePage />
}
