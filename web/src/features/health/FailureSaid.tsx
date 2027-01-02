// What failed, in the server's words; the message itself is a click away.

import React from 'react'
import { ChevronRightIcon } from '@/components/ui/icons'
import { aboutText, codeText, type Failure } from '@/features/health/failure'

export const FailureSaid = ({ failure, line }: { failure: Failure; line: string | null | undefined }) => (
  <div data-testid="failure" data-code={failure.code} className="min-w-0">
    <p className="break-words">{failure.words}</p>
    <p className="mt-0.5 text-xs text-fg-muted">{aboutText(failure)}</p>
    <details className="group mt-1 text-xs text-fg-muted">
      <summary className="inline-flex cursor-pointer list-none items-center gap-1 rounded-control hover:text-fg [&::-webkit-details-marker]:hidden">
        <ChevronRightIcon aria-hidden className="size-3 transition-transform group-open:rotate-90" />
        Details
      </summary>
      {line ? <p className="mt-1 break-words select-text">{line}</p> : null}
      <p className="mt-1 font-mono break-all select-text">{codeText(failure)}</p>
    </details>
  </div>
)
