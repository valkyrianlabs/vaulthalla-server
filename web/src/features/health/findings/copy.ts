// The sentences of the health findings (design/health/findings.md §11) a page needs at once: the state of each finding, the
// Acknowledge / Silence / Turn back on controls and the Silenced list. What only the inspector, the silence dialog and the top
// bar's badge say is in laterCopy.ts, out of the first load. copy.test.ts holds both to the design's rules. Pure (no React).

export const FINDINGS_COPY = {
  attentionTitle: 'Needs attention',
  showMore: (n: number) => `Show ${n} more`,
  showFewer: 'Show fewer',
  openedAt: (when: string) => `Opened ${when}`,
  resolvedAt: (when: string) => `Resolved at ${when}`,
  silencedDescription:
    'You are not told about these: they are left out of the top bar badge and notifications. They still count in the health status.',
  notActiveNow: 'Not active now',
  activeNow: 'Active now',

  // A finding's state.
  active: 'Not acknowledged',
  acknowledged: (who: string, when: string) => `Acknowledged by ${who} ${when}`,
  silencedUntil: (who: string, until: string) => `Silenced by ${who} until ${until}`,
  silencedForever: (who: string) => `Silenced by ${who} until turned back on`,
  silencedAt: (when: string) => `Silenced ${when}`,
  someone: 'someone',
  note: (text: string) => `Note: ${text}`,

  // Controls.
  acknowledge: 'Acknowledge',
  acknowledgeHint: 'Mark this as seen. It needs attention again if it clears and comes back, or gets worse.',
  silence: 'Silence…',
  turnBackOn: 'Turn back on',
  acknowledgedToast: 'Acknowledged',
  turnedBackOnToast: (title: string) => `${title} is turned back on`,
  acknowledgeFailed: 'The finding was not acknowledged',
  turnBackOnFailed: 'The finding was not turned back on',
} as const
