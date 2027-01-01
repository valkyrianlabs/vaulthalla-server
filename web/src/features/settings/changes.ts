// The one draft of all groups, kept as the values somebody changed, and those changes in words.

import { sizeText } from '../../lib/size.ts'
import { titleCase } from '../../lib/format.ts'
import { pathKey, settingsOf, valueOf, type Setting } from './groups.ts'
import { getAt, mergePatch, parseDuration, parseInterval, sameJson, setAt, type Json, type JsonObject } from './patch.ts'
import { LOG_LEVELS, needsRestart, type FieldKind } from './schema.ts'

export const RESTART_COMMAND = 'sudo systemctl restart vaulthalla'

export type Edits = Record<string, { path: string[]; value: Json }>

// A value put back to what it was is no change any more.
export const edit = (edits: Edits, path: string[], value: Json, before: Json | undefined): Edits => {
  const next = { ...edits, [pathKey(path)]: { path, value } }
  if (sameJson(value, before)) delete next[pathKey(path)]
  return next
}

// Without the edits that were saved. What was typed since stays.
export const without = (edits: Edits, saved: Edits): Edits =>
  Object.fromEntries(Object.entries(edits).filter(([key, e]) => saved[key] !== e))

// Without the edits the settings have by now. The same object when there are none.
export const live = (settings: JsonObject, edits: Edits): Edits => {
  const left = Object.entries(edits).filter(([, e]) => !sameJson(e.value, getAt(settings, e.path)))
  return left.length === Object.keys(edits).length ? edits : Object.fromEntries(left)
}

export const applyEdits = (settings: JsonObject, edits: Edits): JsonObject =>
  Object.values(edits).reduce((doc, e) => setAt(doc, e.path, e.value), settings)

export const patchOf = (settings: JsonObject, edits: Edits) => mergePatch(settings, applyEdits(settings, edits))

const UNITS = { s: 'second', m: 'minute', h: 'hour', d: 'day', w: 'week' }
const amount = (n: number, unit: string) => `${n} ${n === 1 ? unit.replace(/s$/, '') : unit}`

export const describe = (type: FieldKind, value: Json | undefined): string => {
  if (value === undefined || value === null || value === '') return 'Not set'
  if (typeof value === 'boolean') return value ? 'On' : 'Off'
  if (Array.isArray(value)) return value.length ? value.map(String).join(', ') : 'None'
  switch (type.kind) {
    case 'int':
      return type.unit && typeof value === 'number' ? amount(value, type.unit) : String(value)
    case 'bytes':
      return typeof value === 'number' ? ((value === 0 && type.zero) || sizeText(value)) : String(value)
    case 'gigabytes':
      return typeof value === 'number' ? sizeText(Math.round(value * 1e9)) : String(value)
    case 'enum':
      return type.options.find(o => o.value === value)?.label ?? String(value)
    case 'logLevel':
      return titleCase(LOG_LEVELS[Number(value)] ?? String(value))
    case 'intervalString':
    case 'durationString': {
      const parsed = parseDuration(value) ?? parseInterval(value)
      return parsed ? amount(parsed.amount, `${UNITS[parsed.unit]}s`) : String(value)
    }
    case 'decimal':
      return type.unit ? `${String(value)} ${type.unit}` : String(value)
    default:
      return typeof value === 'object' ? JSON.stringify(value) : String(value)
  }
}

export interface Change {
  setting: Setting
  value: Json
  before: string
  after: string
  restart: boolean
}

// What is changed now, in the order of the page. An edit the server has meanwhile is none.
export const changesOf = (settings: JsonObject, edits: Edits): Change[] =>
  settingsOf(settings).flatMap(setting => {
    const made = edits[setting.key]
    const old = valueOf(settings, setting)
    if (!made || sameJson(made.value, old)) return []
    let before = describe(setting.def.type, old)
    let after = describe(setting.def.type, made.value)
    // Two sizes that round to the same text are told apart.
    if (before === after) {
      before = `${before} (${JSON.stringify(old)})`
      after = `${after} (${JSON.stringify(made.value)})`
    }
    return [{ setting, value: made.value, before, after, restart: needsRestart(setting.key) }]
  })
