import type { Metadata } from 'next'
import { NAME } from '@/features/packages/name'
import { PackagesPage } from '@/features/packages/PackagesPage'

export const metadata: Metadata = { title: NAME.Many }

export default function Page() {
  return <PackagesPage />
}
