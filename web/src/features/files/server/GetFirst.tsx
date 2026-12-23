'use client'

import React, { useEffect, useState } from 'react'
import { formatBytes } from '@/lib/format'
import { Button } from '@/components/ui/Button'
import { CloudIcon, CircleExclamationIcon } from '@/components/ui/icons'
import { Spinner } from '@/components/ui/Spinner'
import type { Entry } from '@/features/files/entries'
import { waitUntilOnServer } from '@/features/files/onServer'
import { Notice, Stage } from '@/features/files/preview/Frame'
import { errorText, isAbort } from '@/features/files/preview/http'
import type { FsSource } from '@/features/files/source'

// Paging through a folder must not download one film after the other: more than this is asked for.
const WITHOUT_ASKING = 100 * 1024 * 1024

// In the place of the preview while the server gets the file from a bucket.
const GetFirst = ({ source, entry, onReady }: { source: FsSource; entry: Entry; onReady: () => void }) => {
  const [wanted, setWanted] = useState((entry.size ?? Infinity) <= WITHOUT_ASKING)
  const [error, setError] = useState<string | null>(null)
  const ready = React.useRef(onReady)
  ready.current = onReady
  const url = source.contentUrl(entry)

  useEffect(() => {
    if (!wanted) return
    const controller = new AbortController()
    waitUntilOnServer(url, controller.signal).then(
      () => ready.current(),
      e => isAbort(e) || setError(errorText(e)),
    )
    return () => controller.abort()
  }, [wanted, url])

  if (error) return <Notice icon={CircleExclamationIcon} title="This file can’t be opened now" description={error} />
  if (!wanted)
    return (
      <Notice
        icon={CloudIcon}
        title="This file isn’t on this server"
        description={`It is in the vault’s buckets only. To open it, the server downloads the whole file first (${formatBytes(entry.size)}). That can take a while, and the provider may charge for it.`}
        action={
          <Button variant="primary" onClick={() => setWanted(true)}>
            Get it and open
          </Button>
        }
      />
    )
  return (
    <Stage>
      <div className="text-fg-subtle flex flex-col items-center gap-3 px-6 py-14 text-center text-sm" role="status" data-testid="get-first">
        <Spinner className="size-6" />
        <span>
          The server is downloading this file from a bucket ({formatBytes(entry.size)}).
          <span className="text-fg-subtle mt-1 block text-xs">It opens once the whole file is there. If you close this, the download goes on.</span>
        </span>
      </div>
    </Stage>
  )
}

export default GetFirst
