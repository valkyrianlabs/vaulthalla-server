// What is most likely behind a finding, as the server says it (capability `diag.likely`). The guess and its words are the server's;
// what it quotes (a provider's answer, a setting) is shown as the value of a fact and never as a sentence of ours. Pure: see
// model.test.ts.
import type { WsModels } from '@/util/generated/wsContract'
import { movedHref } from '../moved.ts'

type Obj = Record<string, unknown>
const obj = (v: unknown): Obj => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {})
const list = (v: unknown): Obj[] => (Array.isArray(v) ? v.map(obj) : [])
const str = (v: unknown) => (typeof v === 'string' && v.trim() ? v.trim() : null)

export const LIKELY_COPY = {
  title: 'Most likely',
  possible: 'Possible',
  lookFirst: 'Look here first',
  // By what the account may not see or the server couldn't read.
  config_changed: 'Changed settings didn’t count: your role doesn’t show them.',
  unread: 'Part of what was recorded couldn’t be read, so this may leave something out.',
} as const

export interface Likely {
  causes: { id: string; words: string; likely: boolean; facts: { label: string; value: string | null; at: number | null }[]; look: { label: string; href: string | null; line: string | null } | null }[]
  note: string | null
  missing: string[]
}

// Read loosely, as an older server sends none and a newer one may say more. Null where there is nothing to say.
export const likelyOf = (finding: object): Likely | null => {
  const raw = obj((finding as { likely?: WsModels['HealthLikely'] | null }).likely)
  const causes = list(raw.causes).flatMap(c => {
    const words = str(c.words)
    if (!words) return []
    const look = obj(c.look)
    const href = str(look.href)
    const line = look.kind === 'shell' ? str(look.shell) : null
    const path = look.kind === 'open' && href && /^\/(?!\/)/.test(href) ? movedHref(href) : null
    return [{
      id: str(c.id) ?? words,
      words,
      likely: c.confidence === 'likely',
      facts: list(c.evidence).flatMap(f => {
        const label = str(f.label)
        return label ? [{ label, value: str(f.value), at: typeof f.at === 'number' ? f.at : null }] : []
      }),
      look: path || line ? { label: str(look.label) ?? '', href: path, line } : null,
    }]
  })
  const note = causes.length ? null : str(raw.note)
  if (!causes.length && !note) return null
  const told = Array.isArray(raw.missing) ? raw.missing : []
  const missing = [told.includes('config_changed') ? LIKELY_COPY.config_changed : null, told.includes('buckets') || told.includes('events') ? LIKELY_COPY.unread : null]
  return { causes, note, missing: missing.filter(s => s !== null) }
}
