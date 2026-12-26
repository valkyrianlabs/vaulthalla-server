import React from 'react'
import { CloudArrowUpIcon, CloudIcon, HardDriveIcon } from '@/components/ui/icons'
import type { Entry } from '@/features/files/entries'
import { placeOf } from '@/models/localSetting'

const MARKS = { cloud: CloudIcon, going: CloudArrowUpIcon, kept: HardDriveIcon }

export const ServerMark = ({ entry }: { entry: Entry }) => {
  const place = placeOf(entry)
  if (!place) return null
  const Icon = MARKS[place.mark]
  return (
    <span role="img" aria-label={place.text} title={place.text} className="text-fg-subtle ml-1.5 inline-block shrink-0 align-middle [&_svg]:text-inherit">
      <Icon className="size-3.5" aria-hidden />
    </span>
  )
}
