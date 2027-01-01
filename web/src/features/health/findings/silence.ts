// What the silence dialog offers and sends: the lengths, the note and its limit. Pure: see model.test.ts.
import { SILENCE_LABELS } from './laterCopy.ts'
import type { Finding } from './model.ts'

// core ops::health kMaxNoteLength. The server counts the trimmed note's UTF-8 bytes, so that is what is counted here.
export const NOTE_MAX = 500

export type SilenceChoice = keyof typeof SILENCE_LABELS
export const SILENCE_CHOICES: { id: SilenceChoice; label: string; seconds: number | null }[] = [
  { id: 'hour', label: SILENCE_LABELS.hour, seconds: 3_600 },
  { id: 'day', label: SILENCE_LABELS.day, seconds: 86_400 },
  { id: 'week', label: SILENCE_LABELS.week, seconds: 7 * 86_400 },
  { id: 'forever', label: SILENCE_LABELS.forever, seconds: null },
]

// The trimmed note as the server stores it, its length as the server counts it, and whether it is too long.
export const noteOf = (raw: string) => {
  const text = raw.trim()
  const length = new TextEncoder().encode(text).length
  return { text: text || null, length, tooLong: length > NOTE_MAX }
}

export const silencePayload = (finding: Pick<Finding, 'class' | 'subject'>, choice: SilenceChoice, note: string) => {
  const seconds = SILENCE_CHOICES.find(c => c.id === choice)?.seconds ?? null
  const { text } = noteOf(note)
  return {
    class: finding.class,
    ...(finding.subject ? { subject: finding.subject } : {}),
    ...(seconds === null ? {} : { for_seconds: seconds }),
    ...(text ? { note: text } : {}),
  }
}
