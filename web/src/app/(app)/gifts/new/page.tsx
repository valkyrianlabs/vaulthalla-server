import type { Metadata } from 'next'
import { Suspense } from 'react'
import { NAME } from '@/features/packages/name'
import { EditorPage } from '@/features/packages/EditorPage'

export const metadata: Metadata = { title: `New ${NAME.one}` }

export default function Page() {
  return (
    <Suspense>
      <EditorPage />
    </Suspense>
  )
}
