import React from 'react'
import { Skeleton } from '@/components/ui/State'

const Block = ({ lines, title }: { lines: number; title: string }) => (
  <div className="panel space-y-4 p-5">
    <Skeleton className={`h-5 ${title}`} />
    {Array.from({ length: lines }, (_, i) => (
      <div key={i} className="grid grid-cols-[6rem_1fr] gap-6">
        <Skeleton />
        <Skeleton className={['w-2/3', 'w-1/2', 'w-3/4'][i % 3]} />
      </div>
    ))}
  </div>
)

// Holds the place of a detail page that is on its way: its title, its panels, and the narrow column beside them.
export const LoadingDetail = ({ title = true, aside = true }: { title?: boolean; aside?: boolean }) => (
  <div role="status" aria-label="Loading" className="animate-fade-in">
    {title ? (
      <div className="mb-6 space-y-2.5">
        <Skeleton className="h-7 w-56" />
        <Skeleton className="w-80 max-w-full" />
      </div>
    ) : null}
    <div className={aside ? 'grid gap-5 lg:grid-cols-[minmax(0,1fr)_20rem]' : undefined}>
      <div className="space-y-5">
        <Block lines={5} title="w-32" />
        <Block lines={3} title="w-44" />
      </div>
      {aside ? <Block lines={4} title="w-24" /> : null}
    </div>
  </div>
)
