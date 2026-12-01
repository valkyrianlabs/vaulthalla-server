// The create dialog's request builder: a draft the form edits, the template string it becomes (design/core/lockbox.md,
// "Template"), the presets, and the reverse for "Send again". Pure: see draft.test.ts. The limits are the node's; the
// built string is checked with the public page's own parser, so the console never sends a template the page refuses.

import { FIELD_KINDS, MAX_TEMPLATE_BYTES, parseTemplate, type FieldKind } from '../lockbox/template.ts'

export interface DraftField {
  key: string // React key only; ids are assigned by position when the template is built
  label: string
  kind: FieldKind
  hint: string
  required: boolean
}

export interface Draft {
  title: string
  from: string
  message: string
  fields: DraftField[]
  allowExtra: boolean
  allowNote: boolean
}

export const LIMITS = { title: 120, from: 120, message: 2000, label: 80, hint: 200, fields: 32 } as const

export const KIND_LABEL: Record<FieldKind, string> = {
  username: 'Username',
  password: 'Password (hidden)',
  secret: 'Key or token (hidden)',
  url: 'Web address',
  text: 'Short text',
  note: 'Long text',
}

export const KIND_OPTIONS = FIELD_KINDS.map(kind => ({ value: kind, label: KIND_LABEL[kind] }))

let nextKey = 0
const key = () => `field-${++nextKey}`

export const newField = (init: Partial<Omit<DraftField, 'key'>> = {}): DraftField => ({
  key: key(),
  label: '',
  kind: 'text',
  hint: '',
  required: false,
  ...init,
})

export const emptyDraft = (from = ''): Draft => ({
  title: '',
  from,
  message: '',
  fields: [newField({ label: 'Password', kind: 'password', required: true })],
  allowExtra: false,
  allowNote: true,
})

type PresetField = Omit<DraftField, 'key'>
const f = (label: string, kind: FieldKind, required: boolean, hint = ''): PresetField => ({
  label,
  kind,
  required,
  hint,
})

export interface Preset {
  id: string
  label: string
  title: string
  fields: PresetField[]
}

export const PRESETS: Preset[] = [
  {
    id: 'website',
    label: 'Website login',
    title: 'Website login',
    fields: [
      f('Website', 'url', false, 'The address you sign in at'),
      f('Username', 'username', true),
      f('Password', 'password', true),
    ],
  },
  {
    id: 'api',
    label: 'API key',
    title: 'API key',
    fields: [
      f('Service', 'text', false, 'Which service or account the key is for'),
      f('API key', 'secret', true),
      f('Secret', 'secret', false, 'If the service also gave you a secret'),
    ],
  },
  {
    id: 'database',
    label: 'Database',
    title: 'Database access',
    fields: [
      f('Host', 'text', true),
      f('Port', 'text', false),
      f('Database name', 'text', false),
      f('Username', 'username', true),
      f('Password', 'password', true),
    ],
  },
  {
    id: 'ssh',
    label: 'SFTP / SSH',
    title: 'SFTP / SSH access',
    fields: [
      f('Host', 'text', true),
      f('Port', 'text', false, 'Usually 22'),
      f('Username', 'username', true),
      f('Password', 'password', false, 'Leave empty if you send a private key'),
      f('Private key', 'note', false, 'Paste the whole key, including its first and last lines'),
    ],
  },
  {
    id: 'wifi',
    label: 'Wi-Fi',
    title: 'Wi-Fi network',
    fields: [f('Network name', 'text', true), f('Password', 'password', true)],
  },
]

const isBlank = (field: DraftField) => !field.label.trim() && !field.hint.trim()

// A preset replaces the starting field while the form is untouched, and is added after the others otherwise. The title
// is filled in only while empty.
export const applyPreset = (draft: Draft, preset: Preset): Draft => {
  const untouched =
    draft.fields.length === 0
    || draft.fields.every(isBlank)
    || (draft.fields.length === 1 && isStarter(draft.fields[0]))
  const added = preset.fields.map(p => newField(p))
  return {
    ...draft,
    title: draft.title.trim() ? draft.title : preset.title,
    fields: (untouched ? added : [...draft.fields, ...added]).slice(0, LIMITS.fields),
  }
}

const isStarter = (field: DraftField) => field.label === 'Password' && field.kind === 'password' && !field.hint

export const moveField = (fields: DraftField[], index: number, delta: -1 | 1): DraftField[] => {
  const to = index + delta
  if (index < 0 || index >= fields.length || to < 0 || to >= fields.length) return fields
  const out = [...fields]
  const [moved] = out.splice(index, 1)
  out.splice(to, 0, moved)
  return out
}

const chars = (s: string) => [...s].length

export interface DraftProblems {
  title?: string
  from?: string
  message?: string
  fields?: string
  field: Record<string, { label?: string; hint?: string }>
  size?: string
}

export const draftProblems = (draft: Draft): DraftProblems => {
  const out: DraftProblems = { field: {} }
  const title = draft.title.trim()
  if (!title) out.title = 'Give the request a title.'
  else if (chars(title) > LIMITS.title) out.title = `Keep the title to ${LIMITS.title} characters.`
  if (chars(draft.from.trim()) > LIMITS.from) out.from = `Keep this to ${LIMITS.from} characters.`
  if (chars(draft.message.trim()) > LIMITS.message) out.message = `Keep the message to ${LIMITS.message} characters.`
  if (!draft.fields.length) out.fields = 'Ask for at least one thing.'
  else if (draft.fields.length > LIMITS.fields) out.fields = `Ask for at most ${LIMITS.fields} things.`
  for (const field of draft.fields) {
    const problem: { label?: string; hint?: string } = {}
    const label = field.label.trim()
    if (!label) problem.label = 'Name this field.'
    else if (chars(label) > LIMITS.label) problem.label = `Keep it to ${LIMITS.label} characters.`
    if (chars(field.hint.trim()) > LIMITS.hint) problem.hint = `Keep it to ${LIMITS.hint} characters.`
    if (problem.label || problem.hint) out.field[field.key] = problem
  }
  if (!out.title && !out.from && !out.message && !out.fields && !Object.keys(out.field).length) {
    if (new TextEncoder().encode(buildTemplateUnchecked(draft)).length > MAX_TEMPLATE_BYTES)
      out.size = 'The request is too long. Shorten the message or the hints.'
  }
  return out
}

export const hasProblems = (problems: DraftProblems) =>
  Boolean(
    problems.title
    || problems.from
    || problems.message
    || problems.fields
    || problems.size
    || Object.keys(problems.field).length,
  )

const buildTemplateUnchecked = (draft: Draft): string =>
  JSON.stringify({
    v: 1,
    title: draft.title.trim(),
    from: draft.from.trim(),
    message: draft.message.trim(),
    fields: draft.fields.map((field, index) => {
      const hint = field.hint.trim()
      return {
        id: `f${index + 1}`,
        label: field.label.trim(),
        kind: field.kind,
        ...(hint ? { hint } : {}),
        required: field.required,
      }
    }),
    allow_extra: draft.allowExtra,
    allow_note: draft.allowNote,
  })

// The exact string lockbox.create sends and the envelope's hash covers. Throws when the public page would refuse it.
export const buildTemplate = (draft: Draft): string => {
  const raw = buildTemplateUnchecked(draft)
  parseTemplate(raw)
  return raw
}

// "Send again": the form, filled from a lockbox's stored template.
export const draftFromTemplate = (raw: string): Draft => {
  const template = parseTemplate(raw)
  return {
    title: template.title,
    from: template.from,
    message: template.message,
    fields: template.fields.map(field =>
      newField({ label: field.label, kind: field.kind, hint: field.hint, required: field.required }),
    ),
    allowExtra: template.allow_extra,
    allowNote: template.allow_note,
  }
}
