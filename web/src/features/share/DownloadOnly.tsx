'use client'

import React, { useCallback, useEffect, useMemo, useState } from 'react'
import dynamic from 'next/dynamic'
import { Button } from '@/components/ui/Button'
import { ClockIcon, DownloadIcon } from '@/components/ui/icons'
import { formatBytes, formatDateTime } from '@/lib/format'
import type { Entry } from '@/features/files/entries'
import type { FsSource } from '@/features/files/source'
import { startDownload, useTransfers } from '@/features/files/transfers'
import { rootDownload, sessionlessUrl } from '@/features/share/recipient'
import { askForRoom, useShortage } from '@/features/share/quotaStore'
import { useShareSession } from '@/features/share/shareSession'
import { DownloadHelp } from '@/features/transfers/DownloadHelp'
import type { PublicShare } from '@/models/linkShare'

const QuotaError = dynamic(() => import('@/features/share/QuotaError').then(m => m.QuotaError), { ssr: false })

// The whole page of a download link: what it is and one button. Nothing here lists a folder or previews a file. Whoever
// had to confirm their address for it has pressed enough: their download starts by itself.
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
    // Asked for with each download: reopening the link may have given this visitor another session.
    const url = () => sessionlessUrl(share, token, useShareSession.getState().sessionToken) ?? source.downloadUrl('/')
    return { ...source, downloadUrl: url, contentUrl: url }
  }, [source, share, token])
  const { target, label } = rootDownload(share.target_type, source.rootLabel, file ?? null)
  const download = useCallback(() => {
    setStarted(true)
    void startDownload(from, target, label, isDir)
  }, [from, target, label, isDir])

  const saving = useTransfers(state => state.tasks.some(t => t.sourceKey === source.key && t.status === 'done'))

  // A linked server's link comes through this one, which may have a quota for that: said at once, not when somebody presses the button.
  const shortage = useShortage(state => state.shortage)
  const throughHere = token.includes('.')
  const look = useCallback(async () => {
    if (throughHere) useShortage.setState({ shortage: await askForRoom(from.downloadUrl()) })
  }, [from, throughHere])
  useEffect(() => {
    // One that starts by itself asks anyway.
    if (!useShareSession.getState().justConfirmed) void look()
  }, [look])

  const described = file !== undefined
  useEffect(() => {
    if (!described || !useShareSession.getState().justConfirmed) return
    useShareSession.setState({ justConfirmed: false })
    download()
  }, [described, download])

  if (shortage) return <QuotaError className="mx-auto mt-10 max-w-xl" shortage={shortage} onRetry={() => void look()} />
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
        disabled={!described}
        onClick={download}>
        <DownloadIcon aria-hidden /> {started ? 'Download again' : 'Download'}
      </Button>
      {saving ? <p className="mt-3 text-xs text-fg-subtle">Your browser is saving it. If it stops, continue it from your browser’s downloads.</p> : null}
      {described ? <DownloadHelp href={() => from.downloadUrl()} zip={isDir} /> : null}
    </article>
  )
}
