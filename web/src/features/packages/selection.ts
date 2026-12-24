// What a package holds while it is being put together, as rules on entries of one vault: an entry is in when the nearest
// rule on its path (its own, else the closest folder above it) says so. So a picked folder brings everything in it, minus
// what was left out, plus what was picked again inside that. Rules always alternate going down a path: one that repeats
// what the folder above already says is never kept. Core packs the same rules (share/Package.cpp).

export interface Picked {
  id: number
  path: string
  name: string
  kind: 'file' | 'dir'
  size: number | null
  files: number | null // files inside a folder, 1 for a file; null when unknown
}

export const pickedOf = (entry: Omit<Picked, 'files'> & { fileCount?: number }): Picked => ({
  id: entry.id,
  path: entry.path,
  name: entry.name,
  kind: entry.kind,
  size: entry.size,
  files: entry.kind === 'file' ? 1 : (entry.fileCount ?? null),
})

export interface Rule extends Picked {
  include: boolean
}

export type Selection = Rule[]
export type Check = 'all' | 'some' | 'none'

const under = (path: string, folder: string) => path !== folder && path.startsWith(folder === '/' ? '/' : `${folder}/`)

// Whether the folders above `path` bring it in.
export const inherited = (selection: Selection, path: string) => {
  let nearest: Rule | null = null
  for (const rule of selection) if (under(path, rule.path) && (!nearest || rule.path.length > nearest.path.length)) nearest = rule
  return nearest?.include ?? false
}

export const isIn = (selection: Selection, entry: { id: number; path: string }) =>
  selection.find(r => r.id === entry.id)?.include ?? inherited(selection, entry.path)

export const checkOf = (selection: Selection, entry: { id: number; path: string; kind: 'file' | 'dir' }): Check => {
  if (entry.kind === 'dir' && selection.some(r => under(r.path, entry.path))) return 'some'
  return isIn(selection, entry) ? 'all' : 'none'
}

// Takes an entry, with everything in it, in or out.
export const setEntry = (selection: Selection, entry: Picked, include: boolean): Selection => {
  const kept = selection.filter(r => r.id !== entry.id && !under(r.path, entry.path))
  if (inherited(kept, entry.path) === include) return kept
  const { id, path, name, kind, size, files } = entry
  return [...kept, { id, path, name, kind, size, files, include }]
}

// A box that isn't fully ticked ticks; a fully ticked one empties.
export const toggleEntry = (selection: Selection, entry: Picked) => setEntry(selection, entry, checkOf(selection, entry) !== 'all')

// Null where a part isn't known: an unknown size is never shown as a smaller one.
const sum = (selection: Selection, value: (rule: Rule) => number | null) =>
  selection.reduce<number | null>((total, rule) => {
    const v = value(rule)
    return total === null || v === null ? null : total + (rule.include ? v : -v)
  }, 0)

export const totals = (selection: Selection) => ({ size: sum(selection, r => r.size), files: sum(selection, r => r.files) })

export interface Group {
  root: Rule
  exceptions: Rule[] // left out of it, or picked again inside something left out
}

// The rules as people think of them: what was picked, each with its exceptions.
export const groupsOf = (selection: Selection): Group[] =>
  selection
    .filter(r => r.include && !selection.some(other => under(r.path, other.path)))
    .map(root => ({
      root,
      exceptions: selection.filter(r => under(r.path, root.path)).sort((a, b) => (a.path < b.path ? -1 : 1)),
    }))

export const groupTotals = ({ root, exceptions }: Group) => totals([root, ...exceptions])

const count = (n: number, noun: string) => `${n.toLocaleString()} ${noun}${n === 1 ? '' : 's'}`

export const countFiles = (n: number | null) => (n === null ? '' : count(n, 'file'))
