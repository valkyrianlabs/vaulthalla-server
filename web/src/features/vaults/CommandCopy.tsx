'use client'

import React from 'react'
import { CopyButton } from '@/components/ui/Copy'

// A shell command to run on the server (key exports never go through the browser), wrapped in full, with a copy button.
export const CommandCopy = ({ command, label = 'Copy command' }: { command: string; label?: string }) => (
  <div className="mt-2 flex items-start gap-2">
    <code className="border-line text-fg min-w-0 flex-1 rounded-md border bg-black/40 px-2.5 py-2 font-mono text-xs break-all">
      {command}
    </code>
    <CopyButton text={command} label={label} />
  </div>
)
