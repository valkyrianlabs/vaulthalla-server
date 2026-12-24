import React from 'react'
import { formatBytes } from '@/lib/format'
import { PickedIcon } from '@/features/packages/Contents'
import { countFiles } from '@/features/packages/selection'
import type { PackageInfo } from '@/features/packages/model'

export const ContentsList = ({ pack }: { pack: Pick<PackageInfo, 'contents' | 'files' | 'size'> }) => (
  <section aria-label="Inside">
    <h3 className="mb-2 flex items-baseline justify-between text-[13px] font-medium text-fg-muted">
      Inside
      <span className="text-xs font-normal text-fg-subtle tabular">
        {countFiles(pack.files)} · {formatBytes(pack.size)}
      </span>
    </h3>
    <ul className="divide-y divide-line/60 rounded-card border border-line">
      {pack.contents.map((item, i) => (
        <li key={i} className="flex items-center gap-2.5 px-3 py-2 text-sm">
          <PickedIcon item={item} />
          <span className="min-w-0 flex-1 truncate text-fg" title={item.name}>
            {item.name}
          </span>
          <span className="shrink-0 text-xs text-fg-subtle tabular">
            {item.kind === 'dir' ? `${countFiles(item.files)} · ` : ''}
            {formatBytes(item.size)}
          </span>
        </li>
      ))}
    </ul>
  </section>
)
