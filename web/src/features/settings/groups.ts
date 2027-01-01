// How the settings are split up: six groups, each with its sections of config.yaml, and where a setting is to be found.

import { titleCase } from '../../lib/format.ts'
import { getAt, isObject, type Json, type JsonObject } from './patch.ts'
import { rootOf, SECTIONS, type FieldDef, type SectionDef } from './schema.ts'

export type GroupId = 'network' | 'security' | 'storage' | 'connections' | 'monitoring' | 'advanced'

export interface SettingsGroup {
  id: GroupId
  label: string
  description: string
  sections: string[]
}

export const GROUPS: SettingsGroup[] = [
  {
    id: 'network',
    label: 'Network',
    description: 'The ports this server listens on, the addresses people reach it at, and what linked servers pass on.',
    sections: ['websocket_server', 'http_preview_server', 'public_addresses', 'discovery', 'device_server'],
  },
  {
    id: 'security',
    label: 'Security and sharing',
    description: 'Sign-in, passkeys, identity checks, and which links can be made.',
    sections: ['auth', 'sharing'],
  },
  {
    id: 'storage',
    label: 'Storage',
    description: 'Defaults for new vaults, the cache, thumbnails, previews, the trash and sync history.',
    sections: ['vaults', 'caching', 'preview', 'trash', 'sync'],
  },
  {
    id: 'connections',
    label: 'Connections',
    description: 'The S3 gateway, email, and where storage prices come from.',
    sections: ['s3_gateway', 'email', 'operator_emails', 'pricing'],
  },
  {
    id: 'monitoring',
    label: 'Monitoring',
    description: 'Health history, what the server fixes by itself, the audit log, and how much is logged.',
    sections: ['stats_snapshots', 'fixes', 'auditing', 'logging'],
  },
  {
    // Also every section the schema doesn't know.
    id: 'advanced',
    label: 'Advanced',
    description: 'Background services, uploads, the database connection and development mode.',
    sections: ['services', 'transfer', 'database', 'dev'],
  },
]

export const groupById = (id: string) => GROUPS.find(g => g.id === id)
export const groupOf = (section: string): SettingsGroup =>
  GROUPS.find(g => g.sections.includes(section)) ?? GROUPS[GROUPS.length - 1]

export const pathKey = (path: string[]) => path.join('.')
// The id of a setting's control, and so its anchor.
export const settingId = (key: string) => `setting-${key}`

// A key the schema doesn't know: render by its JSON type so it still round-trips.
export const genericDef = (key: string, value: Json | undefined): FieldDef | null => {
  if (typeof value === 'number' && key.endsWith('_bytes'))
    return { key, label: titleCase(key.slice(0, -'_bytes'.length)), type: value === 0 ? { kind: 'bytes', zero: '0 B' } : { kind: 'bytes' } }
  const label = titleCase(key)
  if (typeof value === 'boolean') return { key, label, type: { kind: 'bool' } }
  if (typeof value === 'number') return { key, label, type: { kind: 'int' } }
  if (typeof value === 'string') return { key, label, type: { kind: 'optionalText' } }
  if (value === null) return { key, label, type: { kind: 'optionalText', placeholder: 'Not set' } }
  if (Array.isArray(value))
    return { key, label, type: { kind: 'tags', numeric: value.every(v => typeof v === 'number') && value.length > 0 } }
  return null
}

export interface Block {
  path: string[]
  label?: string
  fields: FieldDef[]
}

// The schema's fields for a section plus a generic block for keys the schema doesn't know.
export const blocksFor = (section: SectionDef, settings: JsonObject): Block[] => {
  if (section.managedAt || section.panel) return []
  const root = rootOf(section)
  const value = settings[root]
  const blocks: Block[] = []
  if (section.fields.length) blocks.push({ path: [root], fields: section.fields })
  for (const group of section.groups ?? [])
    blocks.push({ path: [root, ...group.key.split('.')], label: group.label, fields: group.fields })
  // The section a part was taken out of shows what is unknown.
  if (isObject(value) && !section.at) {
    const known = new Set([
      ...section.fields.map(f => f.key),
      ...(section.groups ?? []).map(g => g.key.split('.')[0]),
      ...(section.hiddenKeys ?? []),
    ])
    const extra = Object.entries(value)
      // A size is there for older consoles too, as <key>_mb.
      .filter(([key]) => !known.has(key) && !(key.endsWith('_mb') && `${key.slice(0, -3)}_bytes` in value))
      .map(([key, v]) => genericDef(key, v))
      .filter((d): d is FieldDef => d !== null)
    if (extra.length) blocks.push({ path: [root], label: blocks.length ? 'Other' : undefined, fields: extra })
  }
  return blocks
}

// The sections this server has, those the schema doesn't know last.
export const sectionsOf = (settings: JsonObject): SectionDef[] => {
  const known = new Set(SECTIONS.map(s => s.key))
  const unknown: SectionDef[] = Object.keys(settings)
    .filter(key => !known.has(key) && isObject(settings[key]))
    .map(key => ({
      key,
      label: titleCase(key),
      description: 'A setting this console doesn’t describe yet.',
      fields: [],
    }))
  return [...SECTIONS.filter(s => s.panel || rootOf(s) in settings), ...unknown]
}

export const sectionsIn = (group: SettingsGroup, sections: SectionDef[]): SectionDef[] =>
  sections
    .filter(s => groupOf(s.key).id === group.id)
    .sort((a, b) => {
      const at = (s: SectionDef) => (group.sections.includes(s.key) ? group.sections.indexOf(s.key) : group.sections.length)
      return at(a) - at(b)
    })

export interface Setting {
  // Its full path, e.g. auth.mfa.policy.
  key: string
  path: string[]
  def: FieldDef
  section: SectionDef
  group: SettingsGroup
  block?: string
}

export const settingsOf = (settings: JsonObject): Setting[] =>
  sectionsOf(settings).flatMap(section =>
    blocksFor(section, settings).flatMap(block =>
      block.fields.map(def => {
        const path = [...block.path, def.key]
        return { key: pathKey(path), path, def, section, group: groupOf(section.key), block: block.label }
      }),
    ),
  )

export interface Place {
  group: SettingsGroup
  section: string
  // The setting, for an anchor to one.
  setting?: string
}

// Where an anchor (#pricing, #setting-auth.mfa.policy) leads. Null for one that is not of the settings.
export const placeOf = (hash: string, settings: JsonObject): Place | null => {
  let anchor = hash.replace(/^#/, '')
  try {
    anchor = decodeURIComponent(anchor)
  } catch {
    return null
  }
  if (!anchor) return null
  const section = sectionsOf(settings).find(s => s.key === anchor)
  if (section) return { group: groupOf(section.key), section: section.key }
  const found = settingsOf(settings).find(s => settingId(s.key) === anchor)
  return found ? { group: found.group, section: found.section.key, setting: found.key } : null
}

export const settingHref = (s: Pick<Setting, 'group' | 'key'>) => `/settings/${s.group.id}#${settingId(s.key)}`

export const valueOf = (settings: JsonObject, s: Setting) => getAt(settings, s.path)
