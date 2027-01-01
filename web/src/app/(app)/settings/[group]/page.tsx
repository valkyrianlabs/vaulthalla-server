import type { Metadata } from 'next'
import { notFound } from 'next/navigation'
import { groupById } from '@/features/settings/groups'
import { GroupPage } from '@/features/settings/GroupPage'

type Props = { params: Promise<{ group: string }> }

export const generateMetadata = async ({ params }: Props): Promise<Metadata> => {
  const group = groupById((await params).group)
  return { title: group ? `${group.label} settings` : 'Settings' }
}

export default async function Page({ params }: Props) {
  const { group } = await params
  if (!groupById(group)) notFound()
  return <GroupPage id={group} />
}
