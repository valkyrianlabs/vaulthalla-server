import React from 'react'
import { CloudIcon, HardDriveIcon } from '@/components/ui/icons'
import type { Entry } from '@/features/files/entries'
import { placeOf } from '@/models/storedWhere'

const MARKS = { cloud: CloudIcon, kept: HardDriveIcon }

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

// Above the files of a folder that is stored in the cloud.
export const CloudFolder = ({ folder }: { folder: Entry }) =>
  folder.store === 'cloud' ?
    <p className="border-line text-fg-muted flex items-center gap-2 border-b px-4 py-2 text-sm" data-testid="cloud-folder">
      <CloudIcon className="text-fg-subtle size-3.5 shrink-0" aria-hidden />
      Stored in the cloud. Opening a file downloads it first, and the provider may charge for that.
    </p>
  : null
