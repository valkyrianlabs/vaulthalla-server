'use client'

import React from 'react'
import { CopyButton } from '@/components/ui/Copy'
import { cn } from '@/util/cn'

export const CopyField = ({ label, value, secret = false }: { label: string; value: string; secret?: boolean }) => (
  <div>
    <div className="text-fg-subtle mb-1 text-xs font-medium">{label}</div>
    <div className="flex items-center gap-2">
      <code
        className={cn(
          'border-line text-fg min-w-0 flex-1 truncate rounded-md border bg-black/40 px-2.5 py-2 font-mono text-xs',
          secret && 'text-accent-text',
        )}
        title={value}>
        {value}
      </code>
      <CopyButton text={value} label={`Copy ${label}`} />
    </div>
  </div>
)
