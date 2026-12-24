// What the file browser hands to a new package. In memory only: a reload starts with an empty one.
import type { Entry } from '@/features/files/entries'
import { NAME } from '@/features/packages/name'
import { pickedOf, setEntry, type Selection } from '@/features/packages/selection'

let start: { vaultId: number; selection: Selection } | null = null

// Keeps `entries` for the editor and returns where it opens.
export const startWith = (vaultId: number, entries: Entry[]) => {
  start = { vaultId, selection: entries.reduce<Selection>((picked, entry) => setEntry(picked, pickedOf(entry), true), []) }
  return `${NAME.href}/new?vault=${vaultId}`
}

export const startOf = (vaultId?: number) => (start && start.vaultId === vaultId ? start.selection : undefined)
export const clearStart = () => {
  start = null
}
