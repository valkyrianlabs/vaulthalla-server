'use client'

import React from 'react'
import { cn } from '@/util/cn'
import { CopyButton } from '@/components/ui/Copy'

export const CopyUrl = ({ url, className }: { url: string; className?: string }) => (
  <div className={cn('flex items-center gap-2 rounded-control border border-line-strong bg-well py-1 pr-1 pl-3', className)}>
    <code className="min-w-0 flex-1 truncate font-mono text-xs text-fg-muted" title={url}>
      {url}
    </code>
    <CopyButton text={url} variant="primary">
      Copy link
    </CopyButton>
  </div>
)
