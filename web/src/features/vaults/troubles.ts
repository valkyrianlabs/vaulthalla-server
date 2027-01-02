// What the console says of a vault whose syncs fail, or stop every time before the end: storage.vault.list and storage.vault.get say
// it of each vault, to everybody who may see it. Its storage status is about the disk and the bucket alone. Pure: see troubles.test.ts.
import { formatDateTime } from '../../lib/format.ts'
import type { Tone } from '../../lib/tone.ts'
import type { WsModels } from '@/util/generated/wsContract'
import { stopText } from './sync/runs/stopText.ts'

export interface SyncTrouble {
  word: string
  tone: Tone
  since: string | null
  // The server's reason, in plain words: only for those who may read it.
  why: string | null
  // The finding that says so too, for a link to it.
  finding: string
}

export const syncTrouble = (sync: WsModels['VaultSyncState'] | undefined): SyncTrouble | null => {
  if (sync?.state !== 'failing' && sync?.state !== 'stalling') return null
  const failing = sync.state === 'failing'
  return {
    word: failing ? 'Sync failing' : 'Sync stops early',
    tone: failing ? 'danger' : 'warn',
    since: sync.since === null ? null : `Since ${formatDateTime(sync.since)}`,
    why: (sync.reason && stopText(sync.reason)) || null,
    finding: `system.storage.sync_${sync.state}`,
  }
}
