// The lockbox template (design/core/lockbox.md, "Template") and the payload the page seals. The page renders from the
// exact string the node served and hashes that same string into the envelope, so it never re-serializes the template.
// The node enforces these limits when the template is created; the page checks them again and refuses to render a
// template it would not have accepted (a node that changed the question is caught by the opener's hash check, a
// malformed one here). Pure: see template.test.ts.

import { MAX_PAYLOAD_BYTES } from './seal.ts'

export const FIELD_KINDS = ['password', 'username', 'text', 'url', 'note', 'secret'] as const
export type FieldKind = (typeof FIELD_KINDS)[number]

export interface TemplateField {
  id: string
  label: string
  kind: FieldKind
  hint: string
  required: boolean
}

export interface LockboxTemplate {
  v: 1
  title: string
  from: string
  message: string
  fields: TemplateField[]
  allow_extra: boolean
  allow_note: boolean
}

export const MAX_TEMPLATE_BYTES = 16 * 1024
export const MAX_EXTRA = 16

const TOP_KEYS = new Set(['v', 'title', 'from', 'message', 'fields', 'allow_extra', 'allow_note'])
const FIELD_KEYS = new Set(['id', 'label', 'kind', 'hint', 'required'])
const FIELD_ID = /^[a-z0-9_]{1,32}$/

// Lengths are in characters (code points), as the node counts them.
const chars = (s: string) => [...s].length

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)

const text = (value: unknown, min: number, max: number, what: string, optional = false): string => {
  if (value === undefined && optional) return ''
  if (typeof value !== 'string') throw new Error(`${what} is missing`)
  const n = chars(value)
  if (n < min || n > max) throw new Error(`${what} has the wrong length`)
  return value
}

const flag = (value: unknown, what: string): boolean => {
  if (value === undefined) return false
  if (typeof value !== 'boolean') throw new Error(`${what} is not true or false`)
  return value
}

export const parseTemplate = (raw: string): LockboxTemplate => {
  if (new TextEncoder().encode(raw).length > MAX_TEMPLATE_BYTES) throw new Error('The request is too large')
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new Error('The request is not readable')
  }
  if (!isObject(parsed)) throw new Error('The request is not readable')
  for (const key of Object.keys(parsed)) if (!TOP_KEYS.has(key)) throw new Error(`The request has an unknown part (${key})`)
  if (parsed.v !== 1) throw new Error('The request uses a version this page does not know')
  if (!Array.isArray(parsed.fields) || parsed.fields.length < 1 || parsed.fields.length > 32) throw new Error('The request has no valid fields')

  const ids = new Set<string>()
  const fields = parsed.fields.map((field: unknown, index): TemplateField => {
    if (!isObject(field)) throw new Error(`Field ${index + 1} is not readable`)
    for (const key of Object.keys(field)) if (!FIELD_KEYS.has(key)) throw new Error(`Field ${index + 1} has an unknown part (${key})`)
    if (typeof field.id !== 'string' || !FIELD_ID.test(field.id) || ids.has(field.id)) throw new Error(`Field ${index + 1} has an invalid id`)
    ids.add(field.id)
    if (typeof field.kind !== 'string' || !(FIELD_KINDS as readonly string[]).includes(field.kind)) throw new Error(`Field ${index + 1} has an unknown kind`)
    return {
      id: field.id,
      label: text(field.label, 1, 80, `Field ${index + 1}'s label`),
      kind: field.kind as FieldKind,
      hint: text(field.hint, 0, 200, `Field ${index + 1}'s hint`, true),
      required: flag(field.required, `Field ${index + 1}'s required flag`),
    }
  })

  return {
    v: 1,
    title: text(parsed.title, 1, 120, 'The title'),
    from: text(parsed.from, 0, 120, 'The sender', true),
    message: text(parsed.message, 0, 2000, 'The message', true),
    fields,
    allow_extra: flag(parsed.allow_extra, 'allow_extra'),
    allow_note: flag(parsed.allow_note, 'allow_note'),
  }
}

export interface ExtraRow {
  label: string
  value: string
}

export interface Answers {
  fields: Record<string, string>
  extra: ExtraRow[]
  note: string
}

export const emptyAnswers = (): Answers => ({ fields: {}, extra: [], note: '' })

export type AnswerProblem = { kind: 'required'; fieldId: string } | { kind: 'extra_label'; index: number } | { kind: 'too_large' }

// The payload JSON, `{"v":1,"fields":{…},"extra":[…],"note":"…"}`: template fields only (empty optional ones left
// out), `extra` only when the template allows it and a row was filled, `note` only when allowed and written.
export const buildPayloadJson = (template: LockboxTemplate, answers: Answers): string => {
  const fields: Record<string, string> = {}
  for (const field of template.fields) {
    const value = answers.fields[field.id] ?? ''
    if (value !== '') fields[field.id] = value
  }
  const payload: { v: 1; fields: Record<string, string>; extra?: ExtraRow[]; note?: string } = { v: 1, fields }
  if (template.allow_extra) {
    const extra = answers.extra.filter(row => row.label.trim() || row.value).slice(0, MAX_EXTRA).map(row => ({ label: row.label.trim(), value: row.value }))
    if (extra.length) payload.extra = extra
  }
  if (template.allow_note && answers.note.trim()) payload.note = answers.note
  return JSON.stringify(payload)
}

export const checkAnswers = (template: LockboxTemplate, answers: Answers): AnswerProblem[] => {
  const problems: AnswerProblem[] = []
  for (const field of template.fields)
    if (field.required && !(answers.fields[field.id] ?? '').trim()) problems.push({ kind: 'required', fieldId: field.id })
  if (template.allow_extra)
    answers.extra.forEach((row, index) => {
      if (row.value && !row.label.trim()) problems.push({ kind: 'extra_label', index })
    })
  if (!problems.length && new TextEncoder().encode(buildPayloadJson(template, answers)).length > MAX_PAYLOAD_BYTES) problems.push({ kind: 'too_large' })
  return problems
}
