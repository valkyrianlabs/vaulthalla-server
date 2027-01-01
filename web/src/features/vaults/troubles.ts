// Which vaults the health findings name as failing to sync, or as stopping every time before the end. The storage status of a vault
// knows nothing of it. Pure: see troubles.test.ts.
import { severityTone, type Tone } from '../../lib/tone.ts'
import { whyOf } from '../health/findings/evidence.ts'

export interface SyncTrouble {
  word: string
  tone: Tone
  // The server's reason, in plain words.
  why: string | null
  // The finding that says so, for a link to it.
  finding: string
}

// The worse one first: a vault in both is told as failing.
const WORDS: [string, string][] = [
  ['system.storage.sync_failing', 'Sync failing'],
  ['system.storage.sync_stalling', 'Sync stops early'],
]

export const syncTroubles = (findings: { class: string; severity: string }[]): Map<number, SyncTrouble> => {
  const out = new Map<number, SyncTrouble>()
  for (const [cls, word] of WORDS)
    for (const finding of findings.filter(f => f.class === cls))
      for (const s of whyOf(finding).subjects)
        if (s.kind === 'vault' && /^\d+$/.test(s.id) && !out.has(Number(s.id))) out.set(Number(s.id), { word, tone: severityTone(finding.severity), why: s.detail, finding: cls })
  return out
}
