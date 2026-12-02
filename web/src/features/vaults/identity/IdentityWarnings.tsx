import React from 'react'
import { TriangleExclamationIcon } from '@/components/ui/icons'
import { cn } from '@/util/cn'

// The server's `warnings` on an answer that configures or lists S3 gateway access or share links of a vault protected
// by an identity check (design/core/identity-gates.md), shown as they come: "The S3 gateway bypasses the identity
// check and is not recommended for protected vaults." Nothing renders without any.
export const IdentityWarnings = ({ warnings, className }: { warnings?: readonly string[] | null; className?: string }) => {
  const unique = [...new Set(warnings ?? [])]
  if (!unique.length) return null
  return (
    <div role="alert" className={cn('rounded-control border-warn-line bg-warn-soft text-warn space-y-1 border px-3 py-2 text-sm', className)} data-testid="identity-warnings">
      {unique.map(warning => (
        <p key={warning} className="flex items-start gap-2">
          <TriangleExclamationIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
          {warning}
        </p>
      ))}
    </div>
  )
}

// Before an action the server hasn't answered yet (binding a bucket, allowing a gateway key or share links on a
// protected vault), the same sentences it will answer with (auth::identity kS3Warning / kShareWarning).
export const S3_IDENTITY_WARNING = 'The S3 gateway bypasses the identity check and is not recommended for protected vaults.'
export const SHARE_IDENTITY_WARNING = 'Share links bypass the identity check and are not recommended for protected vaults.'
