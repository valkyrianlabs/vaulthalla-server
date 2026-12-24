'use client'

import React, { useState } from 'react'
import { cn } from '@/util/cn'
import { Button } from '@/components/ui/Button'
import { CheckIcon, CopyIcon } from '@/components/ui/icons'

export const CopyUrl = ({ url, className }: { url: string; className?: string }) => {
  const [copied, setCopied] = useState(false)
  return (
    <div className={cn('flex items-center gap-2 rounded-control border border-line-strong bg-well py-1 pr-1 pl-3', className)}>
      <code className="min-w-0 flex-1 truncate font-mono text-xs text-fg-muted" title={url}>
        {url}
      </code>
      <Button
        size="sm"
        variant="primary"
        onClick={async () => {
          await navigator.clipboard.writeText(url).catch(() => {})
          setCopied(true)
          setTimeout(() => setCopied(false), 1600)
        }}>
        {copied ? <CheckIcon aria-hidden /> : <CopyIcon aria-hidden />} {copied ? 'Copied' : 'Copy link'}
      </Button>
    </div>
  )
}
