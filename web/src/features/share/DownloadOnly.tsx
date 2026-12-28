'use client'

import React, { useEffect, useMemo, useState } from 'react'
import { Button } from '@/components/ui/Button'
import { ClockIcon, DownloadIcon } from '@/components/ui/icons'
import { formatBytes, formatDateTime } from '@/lib/format'
import type { Entry } from '@/features/files/entries'
import type { FsSource } from '@/features/files/source'
import { startDownload } from '@/features/files/transfers'
import { rootDownload, sessionlessUrl } from '@/features/share/recipient'
import type { PublicShare } from '@/models/linkShare'

// The whole page of a download link: what it is and one button. Nothing here lists a folder or previews a file.
export const DownloadOnly = ({ source, share, token }: { source: FsSource; share: PublicShare; token: string }) => {
  const isDir = share.target_type === 'directory'
  // undefined while a single file is being described; a folder is never looked into.
  const [file, setFile] = useState<Entry | null | undefined>(isDir ? null : undefined)
  const [started, setStarted] = useState(false)

  useEffect(() => {
    if (isDir) return
    let live = true
    // For a file share this asks only for the file's own details.
    source
      .list('/')
      .then(listing => listing.entries[0] ?? null)
      .catch(() => null)
      .then(entry => {
        if (live) setFile(entry)
      })
    return () => {
      live = false
    }
  }, [source, isDir])

  const from = useMemo(() => {
    const url = sessionlessUrl(share, token)
    return url ? { ...source, downloadUrl: () => url, contentUrl: () => url } : source
  }, [source, share, token])
  const { target, label } = rootDownload(share.target_type, source.rootLabel, file ?? null)

  return (
    <article className="panel mx-auto mt-10 max-w-xl px-6 py-8 text-center sm:px-10 sm:py-10">
      <div className="mx-auto grid size-14 place-items-center rounded-2xl border border-accent-line bg-accent-soft text-accent-text">
        <DownloadIcon className="size-6" aria-hidden />
      </div>
      <h1 className="mt-5 text-2xl font-semibold tracking-tight text-balance break-words text-fg">{label}</h1>
      <p className="mt-2 text-sm text-fg-subtle">
        {isDir ? 'A folder. It arrives as one ZIP file.' : file && file.size != null ? formatBytes(file.size) : 'One file'}
      </p>
      {share.expires_at ? (
        <p className="mt-2 flex items-center justify-center gap-1.5 text-xs text-fg-faint">
          <ClockIcon className="size-3" aria-hidden /> Expires {formatDateTime(share.expires_at)}
        </p>
      ) : null}
      <Button
        variant="primary"
        size="lg"
        className="mt-6 w-full"
        disabled={file === undefined}
        onClick={() => {
          setStarted(true)
          void startDownload(from, target, label, isDir)
        }}>
        <DownloadIcon aria-hidden /> {started ? 'Download again' : 'Download'}
      </Button>
    </article>
  )
}
