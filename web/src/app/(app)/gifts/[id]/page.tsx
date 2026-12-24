import type { Metadata } from 'next'
import { Suspense } from 'react'
import { NAME } from '@/features/packages/name'
import { EditorPage } from '@/features/packages/EditorPage'

export const metadata: Metadata = { title: NAME.One }

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  return (
    <Suspense>
      <EditorPage id={id} />
    </Suspense>
  )
}
