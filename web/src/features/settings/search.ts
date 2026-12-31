// The search over every setting: its label, hint, key, and the names of the section and part it is in.

import { groupOf, sectionsOf, settingHref, settingsOf, type SettingsGroup } from './groups.ts'
import type { JsonObject } from './patch.ts'

export interface Found {
  id: string
  label: string
  // Where it is, from the group down.
  where: string[]
  hint?: string
  href: string
}

interface Entry extends Found {
  words: { label: string; key: string; section: string; rest: string }
}

const plain = (text: string) =>
  text
    .toLowerCase()
    .replace(/[’'`]/g, '')
    .replace(/[^\p{L}\p{N}]+/gu, ' ')
    .trim()

const section = (group: SettingsGroup, name: string, block?: string) => [group.label, name, ...(block ? [block] : [])]

export const searchIndex = (settings: JsonObject): Entry[] => [
  ...sectionsOf(settings).map(s => {
    const group = groupOf(s.key)
    return {
      id: s.key,
      label: s.label,
      where: [group.label],
      hint: s.description,
      href: `/settings/${group.id}#${s.key}`,
      words: { label: plain(s.label), key: plain(s.key), section: '', rest: plain(`${s.description} ${s.keywords ?? ''}`) },
    }
  }),
  ...settingsOf(settings).map(s => ({
    id: s.key,
    label: s.def.label,
    where: section(s.group, s.section.label, s.block),
    hint: s.def.hint,
    href: settingHref(s),
    words: {
      label: plain(s.def.label),
      // As it is written, and as words: "max_connections", "max connections".
      key: plain(s.key),
      section: plain(`${s.section.label} ${s.block ?? ''}`),
      rest: plain(s.def.hint ?? ''),
    },
  })),
]

const starts = (text: string, word: string) => text.startsWith(word) || text.includes(` ${word}`)

// Every word has to be somewhere. A word in the label counts most, one in the hint least.
const score = ({ words }: Entry, typed: string[]) => {
  let total = 0
  for (const word of typed) {
    const best =
      starts(words.label, word) ? 8
      : starts(words.section, word) ? 5
      : starts(words.key, word) ? 4
      : words.label.includes(word) ? 3
      : starts(words.rest, word) ? 2
      : words.key.includes(word) || words.section.includes(word) || words.rest.includes(word) ? 1
      : 0
    if (!best) return 0
    total += best
  }
  return words.label === typed.join(' ') ? total + 8 : total
}

export const searchSettings = (index: Entry[], text: string): Found[] => {
  const typed = plain(text).split(' ').filter(Boolean)
  if (!typed.length) return []
  return index
    .map(entry => ({ entry, points: score(entry, typed) }))
    .filter(r => r.points > 0)
    .sort((a, b) => b.points - a.points)
    .map(r => r.entry)
}
