// The sentences of the health findings that load with what says them: the inspector, the silence dialog and the top bar's badge. The
// others are in copy.ts. Pure (no React).
import { FINDINGS_COPY } from './copy.ts'

export const LATER_COPY = {
  // The inspector.
  inspectorTitle: 'Finding details',
  close: 'Close',
  about: 'What it is about',
  openFailure: (operation: string, when: string | null) => `${operation}${when ? `, ${when}` : ''}: show the failed operation`,
  around: 'Around this time',
  nothingAround: 'Nothing else happened in the hour before it opened.',
  causes: 'Common causes',
  whatYouCanDo: 'What you can do',
  onTheServer: 'In a terminal on the server',
  openedOften: (n: number) => `opened ${n} times in 7 days`,
  goneBody: 'The server doesn’t report this any more.',
  lastDay: 'Last 24 hours',

  // The silence dialog.
  silenceTitle: (title: string) => `Silence “${title}”`,
  silenceBody:
    'You stop being told about this kind of finding, now and when it comes back: it leaves the top bar badge and notifications and is listed under Silenced. It still counts in the health status. If it gets worse, you are told again.',
  silenceFor: 'For how long',
  noteLabel: 'Note (optional)',
  noteHint: (max: number) => `Up to ${max} characters. Other operators see it next to the silence.`,
  noteTooLong: (max: number, length: number) => `At most ${max} characters (${length} now).`,
  silenceConfirm: 'Silence',
  cancel: 'Cancel',
  silencedToast: (title: string) => `${title} is silenced`,
  silenceFailed: 'The finding was not silenced',

  // The top bar badge counts only what nobody has acknowledged or silenced; the health pages keep the true counts.
  badgeUnknown: 'Health unknown',
  badgeStale: 'The last health check failed',
  badgeAllSeen: 'Nothing new',
  badgeAllSeenTitle: (counts: string) => `System health: ${counts}, all acknowledged or silenced`,
  badgeTitle: (label: string) => `System health: ${label}`,
} as const

// The silence lengths an operator can choose (§3: a silence lasts for a time, or until someone turns it back on).
export const SILENCE_LABELS = {
  hour: '1 hour',
  day: '24 hours',
  week: '7 days',
  forever: 'Until turned back on',
} as const

// Every string of both files, for copy.test.ts.
export const allCopy = (): string[] => {
  const out: string[] = Object.values(SILENCE_LABELS)
  for (const value of Object.values({ ...FINDINGS_COPY, ...LATER_COPY })) {
    if (typeof value === 'string') out.push(value)
    else out.push((value as (...args: (string | number)[]) => string)('X', 'Y'))
  }
  return out
}
