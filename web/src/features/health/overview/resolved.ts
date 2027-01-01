// What was in "Needs attention" and isn't raised any more. Pure: see resolved.test.ts.
export interface Raised {
  class: string
  subject: string
  state: string
}

export const keyOf = (f: Pick<Raised, 'class' | 'subject'>) => (f.subject ? `${f.class}|${f.subject}` : f.class)

export interface Resolved<F> {
  finding: F
  // Where it stood in the list, so it clears in its place.
  index: number
}

// `before` is what the page showed; `now` is every finding the server raises, silenced ones too: silencing one doesn't resolve it.
export const resolvedSince = <F extends Raised>(before: F[], now: Raised[]): Resolved<F>[] => {
  const raised = new Set(now.map(keyOf))
  return before.map((finding, index) => ({ finding, index })).filter(({ finding }) => !raised.has(keyOf(finding)))
}

export interface Shown<F, R> {
  key: string
  finding: F
  resolved: R | null
}

// The list with the ones that just cleared still in their places. One that came back is raised again, not resolved.
export const withResolved = <F extends Raised, R extends Resolved<F>>(attention: F[], resolved: R[]): Shown<F, R>[] => {
  const raised = new Set(attention.map(keyOf))
  const out: Shown<F, R>[] = attention.map(finding => ({ key: keyOf(finding), finding, resolved: null }))
  for (const r of [...resolved].sort((a, b) => a.index - b.index))
    if (!raised.has(keyOf(r.finding))) out.splice(Math.min(r.index, out.length), 0, { key: keyOf(r.finding), finding: r.finding, resolved: r })
  return out
}
