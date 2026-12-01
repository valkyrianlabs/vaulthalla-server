// Opening a sealed console lockbox in the browser (design/core/lockbox.md, "Openers"): unwrap the opener key, check that
// the question is the one it was created for, open the LBX1 envelope (seal.ts) and read the answer. Pure and
// runtime-neutral: see opener.test.ts. What it returns lives only in the caller's component state.

import { equalBytes, open, templateHash } from '../lockbox/seal.ts'
import { parseTemplate, type ExtraRow, type FieldKind, type LockboxTemplate } from '../lockbox/template.ts'
import { unwrapOpener, type WrapSecret } from './wrap.ts'

// The node answered a template other than the one the key was created for, or the client was asked another one.
export class TemplateChangedError extends Error {
  constructor() {
    super('The question on the server is not the one you created')
    this.name = 'TemplateChangedError'
  }
}

// Standard base64 (padded), as lockbox.collect returns the envelope.
export const fromBase64 = (text: string): Uint8Array<ArrayBuffer> => {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4) throw new Error('The sealed answer is not readable')
  const bin = atob(text)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export interface OpenedAnswer {
  id: string
  label: string
  kind: FieldKind
  value: string
}

export interface OpenedLockbox {
  answers: OpenedAnswer[]
  // Optional fields the client left empty.
  skipped: string[]
  extra: ExtraRow[]
  note: string
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

// `{"v":1,"fields":{…},"extra":[…],"note":"…"}`, in the template's field order. A field the template doesn't name (the
// page never sends one) is still shown, under its id, so nothing the client sent is hidden.
export const readPayload = (json: string, template: LockboxTemplate): OpenedLockbox => {
  let parsed: unknown
  try {
    parsed = JSON.parse(json)
  } catch {
    throw new Error('The answer is not readable')
  }
  if (!isObject(parsed) || parsed.v !== 1 || !isObject(parsed.fields)) throw new Error('The answer is not readable')
  const fields = parsed.fields
  const answers: OpenedAnswer[] = []
  const skipped: string[] = []
  for (const field of template.fields) {
    const value = fields[field.id]
    if (typeof value === 'string' && value !== '')
      answers.push({ id: field.id, label: field.label, kind: field.kind, value })
    else skipped.push(field.label)
  }
  const known = new Set(template.fields.map(f => f.id))
  for (const [id, value] of Object.entries(fields))
    if (!known.has(id) && typeof value === 'string' && value !== '')
      answers.push({ id, label: id, kind: 'text', value })
  const extra =
    Array.isArray(parsed.extra) ?
      parsed.extra
        .filter(isObject)
        .map(row => ({
          label: typeof row.label === 'string' ? row.label : '',
          value: typeof row.value === 'string' ? row.value : '',
        }))
        .filter(row => row.label || row.value)
    : []
  return { answers, skipped, extra, note: typeof parsed.note === 'string' ? parsed.note : '' }
}

export interface SealedLockbox {
  id: string
  template: string // from lockbox.get, exactly as served
  opener_wrap: string
  opener_key_sha256: string
}

// Unwraps the key with `secret`, refuses a changed question, opens `envelope` (from lockbox.collect, or a function that
// collects it only once the key is unlocked) and reads the answer. Errors: WrapError (wrong passphrase or passkey, a
// wrap for another key, damage), TemplateChangedError, or a plain Error for an envelope that doesn't open.
export const openSealed = async (
  lockbox: SealedLockbox,
  secret: WrapSecret,
  envelope: string | (() => Promise<string>),
): Promise<OpenedLockbox> => {
  const opener = await unwrapOpener(lockbox.opener_wrap, secret, lockbox.opener_key_sha256)
  if (!equalBytes(opener.templateSha256, await templateHash(lockbox.template))) throw new TemplateChangedError()
  const template = parseTemplate(lockbox.template)
  const bytes = fromBase64(typeof envelope === 'string' ? envelope : await envelope())
  let json: string
  try {
    json = await open({
      envelope: bytes,
      privateKey: opener.privateKey,
      recipientKey: opener.recipientKey,
      lockboxId: lockbox.id,
      template: lockbox.template,
    })
  } catch (error) {
    if (error instanceof Error && /different template/.test(error.message)) throw new TemplateChangedError()
    throw error
  } finally {
    bytes.fill(0)
  }
  return readPayload(json, template)
}
