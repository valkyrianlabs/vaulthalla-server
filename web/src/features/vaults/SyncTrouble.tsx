import React from 'react'
import Link from 'next/link'
import { cn } from '@/util/cn'
import { Badge } from '@/components/ui/Badge'
import { STATS_VIEW, useCan } from '@/lib/permissions'
import { useVaultLinks } from '@/features/health/vaultLinks'
import type { SyncTrouble as Trouble } from '@/features/vaults/troubles'

const SHAPE = 'inline-flex max-w-full shrink-0 rounded-full'
const said = (trouble: Trouble) => [trouble.why, trouble.since].filter(Boolean).join('\n') || undefined
const Word = ({ trouble }: { trouble: Trouble }) => (
  <Badge tone={trouble.tone} dot>
    {trouble.word}
  </Badge>
)

// The badge and since when, where nothing may be a link: in a menu.
export const SyncTroubleNote = ({ trouble }: { trouble: Trouble }) => (
  <span className="flex flex-wrap items-center gap-x-2 gap-y-1" title={said(trouble)}>
    <Word trouble={trouble} />
    {trouble.since ? <span className="text-xs text-fg-subtle">{trouble.since}</span> : null}
  </span>
)

// Leads to the vault's runs, or to the finding for those who may not read them but may read Health. Others are told, and that's all.
export const SyncTrouble = ({ vaultId, trouble }: { vaultId: number; trouble: Trouble }) => {
  const opens = useVaultLinks(true)
  const health = useCan(STATS_VIEW)
  const href = opens(vaultId, true) ? `/vaults/${vaultId}/sync` : health ? `/health?finding=${trouble.finding}` : null
  return href ? (
    <Link href={href} title={said(trouble)} className={`${SHAPE} transition-[filter] hover:brightness-125`}>
      <Word trouble={trouble} />
    </Link>
  ) : (
    <span title={said(trouble)} className={SHAPE}>
      <Word trouble={trouble} />
    </span>
  )
}

// The same with since when beside it. `tight`: it leaves a desktop's line to what shares it, by going below it, or, where the line is
// long enough for the badge, with since when in its title alone.
export const SyncTroubleSince = ({ vaultId, trouble, tight = false }: { vaultId: number; trouble: Trouble; tight?: boolean }) => (
  <span className={cn('inline-flex max-w-full flex-wrap items-center gap-x-2 gap-y-1', tight && 'lg:max-[1400px]:order-last lg:max-[1400px]:w-full')} data-testid="vault-sync-trouble">
    <SyncTrouble vaultId={vaultId} trouble={trouble} />
    {trouble.since ? <span className={cn('text-xs text-fg-subtle', tight && 'min-[1400px]:sr-only')}>{trouble.since}</span> : null}
  </span>
)
