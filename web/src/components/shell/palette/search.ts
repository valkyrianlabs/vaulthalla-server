// The command palette's search: fuzzy, over anything with a name. Pure: see search.test.ts.

export type Kind = 'recent' | 'page' | 'action' | 'vault' | 'user' | 'group' | 'share' | 'setting' | 'finding' | 'trend'

export interface Entry {
  id: string
  kind: Kind
  label: string
  // Said beside it: where it is, or what it is.
  hint?: string
  // More words it is found by.
  words?: string
  // Lifts it over others that match as well (a page over a setting of the same name).
  weight?: number
}

// [from, to) in the label.
export type Mark = [number, number]
export interface Hit<T extends Entry = Entry> {
  entry: T
  points: number
  marks: Mark[]
}

const isWord = /[\p{L}\p{N}]/u
// Same length as what went in, so places in it are places in the label.
const fold = (text: string) =>
  [...text]
    .map(c => {
      const plain = c.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()
      return plain.length === c.length ? plain : c.toLowerCase().length === c.length ? c.toLowerCase() : c
    })
    .join('')

const starts = (text: string, at: number) => at === 0 || !isWord.test(text[at - 1])

// Where `token` is, at the start of a word if there is such a place.
const find = (text: string, token: string): { at: number; word: boolean } | null => {
  let any = -1
  for (let at = text.indexOf(token); at >= 0; at = text.indexOf(token, at + 1)) {
    if (starts(text, at)) return { at, word: true }
    if (any < 0) any = at
  }
  return any < 0 ? null : { at: any, word: false }
}

// One slip of the finger: a letter too many, too few, wrong, or two swapped.
const nearly = (word: string, token: string) => {
  for (const length of [token.length, token.length + 1, token.length - 1]) {
    const part = word.slice(0, length)
    if (part.length !== length) continue
    let a = 0
    while (a < part.length && part[a] === token[a]) a++
    let z = 0
    while (z < Math.min(part.length, token.length) - a && part[part.length - 1 - z] === token[token.length - 1 - z]) z++
    const left = part.length - a - z
    const right = token.length - a - z
    if (left <= 1 && right <= 1) return true
    if (left === 2 && right === 2 && part[a] === token[a + 1] && part[a + 1] === token[a]) return true
  }
  return false
}

const words = (text: string) => [...text.matchAll(/[\p{L}\p{N}]+/gu)].map(m => ({ at: m.index, text: m[0] }))

// The letters in their order, each at the start of a word or right after the one before: "sgw" finds "S3 gateway".
const letters = (text: string, token: string): Mark[] | null => {
  const walk = (i: number, from: number): number[] | null => {
    if (i === token.length) return []
    for (let at = text.indexOf(token[i], from); at >= 0; at = text.indexOf(token[i], at + 1)) {
      if (at !== from && !starts(text, at)) continue
      if (i === 0 && !starts(text, at)) continue
      const rest = walk(i + 1, at + 1)
      if (rest) return [at, ...rest]
    }
    return null
  }
  return walk(0, 0)?.map((at): Mark => [at, at + 1]) ?? null
}

const inLabel = (label: string, token: string): { points: number; marks: Mark[] } | null => {
  const found = find(label, token)
  if (found?.word) return { points: found.at === 0 ? 120 : 100, marks: [[found.at, found.at + token.length]] }
  if (found && token.length > 1) return { points: 55, marks: [[found.at, found.at + token.length]] }
  if (token.length < 2) return null
  const spread = letters(label, token)
  if (spread) return { points: 45, marks: spread }
  const near = token.length >= 4 && words(label).find(w => nearly(w.text, token))
  return near ? { points: 40, marks: [[near.at, near.at + near.text.length]] } : null
}

const beside = (text: string, token: string) => {
  const found = find(text, token)
  if (found?.word) return 30
  if (found && token.length > 2) return 12
  return token.length >= 4 && words(text).some(w => nearly(w.text, token)) ? 8 : 0
}

const merged = (marks: Mark[]) => {
  const out: Mark[] = []
  for (const [from, to] of [...marks].sort((a, b) => a[0] - b[0])) {
    const last = out.at(-1)
    if (last && from <= last[1]) last[1] = Math.max(last[1], to)
    else out.push([from, to])
  }
  return out
}

// Every word that was typed has to be somewhere; the label counts most.
export const match = <T extends Entry>(entry: T, typed: string): Hit<T> | null => {
  const text = fold(typed.trim())
  const tokens = text.split(/\s+/).filter(Boolean)
  const label = fold(entry.label)
  const other = fold(`${entry.hint ?? ''} ${entry.words ?? ''}`)
  let points = 0
  const marks: Mark[] = []
  for (const token of tokens) {
    const hit = inLabel(label, token)
    const side = beside(other, token)
    if (!hit && !side) return null
    if (hit && hit.points >= side) {
      points += hit.points
      marks.push(...hit.marks)
    } else points += side
  }
  points /= tokens.length || 1
  if (label === text) points += 80
  else if (tokens.length > 1 && label.startsWith(text)) points += 40
  return { entry, points: points + (entry.weight ?? 0) - Math.min(label.length, 60) / 10, marks: merged(marks) }
}

export interface Section<T extends Entry = Entry> {
  kind: Kind
  hits: Hit<T>[]
}

// What was found, each kind together, the kind with the best hit first. Weak hits don't stand beside strong ones.
export const search = <T extends Entry>(entries: T[], typed: string, most = 6): Section<T>[] => {
  const hits = entries.map(e => match(e, typed)).filter(h => h !== null)
  const best = Math.max(0, ...hits.map(h => h.points))
  const sections = new Map<Kind, Hit<T>[]>()
  for (const hit of hits.sort((a, b) => b.points - a.points)) {
    if (hit.points < best * 0.2) continue
    const list = sections.get(hit.entry.kind) ?? []
    if (list.length < most) list.push(hit)
    sections.set(hit.entry.kind, list)
  }
  return [...sections].map(([kind, list]) => ({ kind, hits: list }))
}
