'use client'

import React, { useState } from 'react'
import { formatInt } from '@/lib/format'

// For whoever gets something large: what to do when it stops, and how to tell that all of it arrived.
export const DownloadHelp = ({ href, zip }: { href: () => string; zip: boolean }) => {
  // undefined: not asked yet.
  const [size, setSize] = useState<number | null>()
  const ask = async () => {
    if (size !== undefined) return
    setSize(null)
    // Only the headers: it fetches nothing, and isn't a download.
    const response = await fetch(href(), { method: 'HEAD' }).catch(() => null)
    const length = Number(response?.ok ? response.headers.get('content-length') : 0)
    if (length > 0) setSize(length)
  }
  return (
    <details className="mt-5 rounded-card border border-line bg-surface-1 px-4 py-2.5 text-left text-[13px] text-fg-muted" onToggle={event => event.currentTarget.open && void ask()}>
      <summary className="cursor-pointer select-none">If it stops, and how to check it</summary>
      <div className="mt-3 space-y-3 pb-1 leading-relaxed">
        <p>
          <span className="font-medium text-fg">If the download stops,</span> open your browser’s list of downloads and press Resume (in Safari, the round arrow). It goes on where it stopped, also hours later. If there is no such button, open this link again in the same browser and download it once more.
        </p>
        <p>
          <span className="font-medium text-fg">To check that all of it arrived,</span> look at the size of the file.{' '}
          {size ? (
            <>
              It should be exactly <span className="text-fg tabular">{formatInt(size)}</span> bytes. On a Mac, select it and press Command-I; on Windows, right-click it and choose Properties.
            </>
          ) : (
            'Your browser shows it in its list of downloads, too.'
          )}
        </p>
        {zip ? (
          <p>
            <span className="font-medium text-fg">To check what is inside the ZIP</span> on a Mac or Linux, open Terminal, type <code className="rounded bg-well px-1 py-0.5 font-mono text-xs">unzip -tq</code> and a space, drag the file into the window and press Return. “No errors detected” means that every file in it is as it was sent. On Windows, 7-Zip does the same with Test archive.
          </p>
        ) : null}
      </div>
    </details>
  )
}
