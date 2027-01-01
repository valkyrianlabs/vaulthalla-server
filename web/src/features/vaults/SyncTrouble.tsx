import React from 'react'
import Link from 'next/link'
import { Badge } from '@/components/ui/Badge'
import { STATS_VIEW, useCan } from '@/lib/permissions'
import { useVaultLinks } from '@/features/health/vaultLinks'
import type { SyncTrouble as Trouble } from '@/features/vaults/troubles'

// Leads to the vault's runs, or to the finding for those who may not read them but may read Health. Others are told, and that's all.
export const SyncTrouble = ({ vaultId, trouble }: { vaultId: number; trouble: Trouble }) => {
  const opens = useVaultLinks(true)
  const health = useCan(STATS_VIEW)
  const href = opens(vaultId, true) ? `/vaults/${vaultId}/sync` : health ? `/health?finding=${trouble.finding}` : null
  const title = [trouble.why, trouble.since].filter(Boolean).join('\n') || undefined
  const badge = (
    <Badge tone={trouble.tone} dot>
      {trouble.word}
    </Badge>
  )
  const shape = 'inline-flex max-w-full shrink-0 rounded-full'
  return href ? (
    <Link href={href} title={title} className={`${shape} transition-[filter] hover:brightness-125`}>
      {badge}
    </Link>
  ) : (
    <span title={title} className={shape}>
      {badge}
    </span>
  )
}
