'use client'

import React, { useEffect, useState } from 'react'
import dynamic from 'next/dynamic'
import { useRouter } from 'next/navigation'
import { Meter } from '@/components/ui/Stat'
import { Panel } from '@/components/ui/Panel'
import { formatBytes, formatInt } from '@/lib/format'
import { Disclosure, DetailSkeleton, PartPage, Tile } from '@/features/health/components'
import { useHash } from '@/features/health/pageHooks'
import { movedHref } from '@/features/health/moved'
import { amount, parts } from '@/features/health/read'
import { useHealth, useMetric } from '@/features/health/state'

const loading = () => <DetailSkeleton />
const RestoredServer = dynamic(() => import('@/features/health/RestoredServer'), { ssr: false })
const ServerTrash = dynamic(() => import('@/features/trash/ServerTrash'), { ssr: false, loading })
const load = () => import('@/features/health/details/Storage')
const Vaults = dynamic(() => load().then(m => m.Vaults), { ssr: false, loading })
const Cleanup = dynamic(() => load().then(m => m.Cleanup), { ssr: false, loading })

// The database has a page of its own now; links from before land there.
const useMoved = () => {
  const router = useRouter()
  const here = `/health/storage#${useHash()}`
  useEffect(() => {
    if (movedHref(here) !== here) router.replace(movedHref(here))
  }, [router, here])
}

export function StoragePage() {
  useMoved()
  const { overview, disk } = useHealth()
  const metric = useMetric()
  // Stays once shown: the finding is gone as soon as the answer was given, and the panel says what happens then.
  const ahead = overview.data?.cards.find(c => c.id === 'system.storage')?.errors.some(e => e.code === 'system.storage.bucket_ahead') ?? false
  const [asked, setAsked] = useState(false)
  if (ahead && !asked) setAsked(true)

  const [late, files, off] = [metric('retention', 'overdue'), metric('retention', 'trash'), metric('storage', 'inactive')]
  return (
    <PartPage
      href="/health/storage"
      before={
        asked ? (
          <Panel
            id="restored-server"
            title="Was this server restored from a backup?"
            description="These buckets hold newer files than this server knows, written under its own name. Nothing is uploaded or deleted there until you answer. One answer is enough for all of them.">
            <RestoredServer />
          </Panel>
        ) : null
      }
      first={
        // No server records how full its disk was, so it has a bar and no line.
        <Tile label="Free on this server’s disk" value={disk ? formatBytes(disk.free_bytes) : null} hint={disk ? `of ${formatBytes(disk.size_bytes)}` : null} window={disk ? 'now' : 'Not measured'}>
          {disk ? <Meter ratio={disk.used_bytes / disk.size_bytes} label="Used on this server’s disk" className="mb-1" /> : null}
        </Tile>
      }>
      <Disclosure title="All vaults" summary={parts(amount(metric('storage', 'vaults'), 'vault'), off ? `${formatInt(off)} turned off` : null)}>
        <Vaults />
      </Disclosure>
      <Disclosure
        id="trash"
        title="Disk and trash"
        // What the server says about a disk that is filling up is in there.
        open={Boolean(disk?.warning)}
        summary={files === null ? null : files ? `${amount(files, 'file')} in the trash` : 'The trash is empty'}>
        <p className="mb-3 text-sm text-fg-subtle">Deleted and replaced files wait in the trash for a while, and take space until they are gone.</p>
        <ServerTrash />
      </Disclosure>
      <Disclosure id="retention" title="Cleanup" summary={late === null ? null : late ? `${amount(late, 'file')} past ${late === 1 ? 'its' : 'their'} time` : 'Nothing in the trash is past its time'}>
        <Cleanup />
      </Disclosure>
    </PartPage>
  )
}
