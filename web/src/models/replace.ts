// Uploading over names that are taken: what the server knows of both contents (daemon: ops/Replace.hpp), what a person is
// told of it, and what each answer means for every file. Pure; see replace.test.ts.

import { formatBytes, formatDateTime } from '../lib/format.ts'
import type { WsModels, WsContract } from '../util/generated/wsContract.ts'
import { keepText } from './trash.ts'

export type ReplaceCheck = WsModels['ReplaceCheck']
export type Kept = Pick<WsContract['fs.replace.check']['response'], 'kept' | 'kept_seconds' | 'low_space' | 'ask' | 'asks' | 'may_keep_versions'>
export type Choice = 'replace' | 'both'
export type Where = Pick<Kept, 'kept' | 'kept_seconds' | 'low_space'>

// A file's own date (File.lastModified, in milliseconds) as the daemon takes it. Null, "not known": a browser's 0, and what no
// file can have (years after 9999, from a damaged file system). A date is never a reason to refuse a file.
export const ownDate = (lastModified: number) => (lastModified > 0 && lastModified < 253_402_300_800_000 ? Math.floor(lastModified / 1000) : null)

// Of the answers for two parts of one upload: what is true of all its files.
export const leastKept = (a: Kept, b: Kept): Kept => {
  const order = ['version', 'trash', 'nothing']
  return {
    ...b,
    kept: order.indexOf(a.kept) > order.indexOf(b.kept) ? a.kept : b.kept,
    low_space: a.low_space || b.low_space,
    ask: a.ask || b.ask,
  }
}

// The free names of an upload whose files were checked in parts: the daemon keeps them apart within a part only. `isFree` asks
// it about a name. Changes `checks`.
export const giveOwnNames = async (checks: ReplaceCheck[], names: readonly string[], isFree: (name: string) => Promise<boolean>) => {
  const given = new Set(names)
  for (const [i, check] of checks.entries()) {
    if (!check.free_name) continue
    let name = check.free_name
    for (let n = 2; given.has(name) || (name !== check.free_name && !(await isFree(name))); n += 1) name = numbered(names[i], n)
    given.add(name)
    if (name !== check.free_name) checks[i] = { ...check, free_name: name }
  }
}

// "a/b (2).txt", as the daemon names them (ops/Replace.cpp, freeName).
const numbered = (path: string, n: number) => {
  const at = path.lastIndexOf('/') + 1
  const dot = path.lastIndexOf('.')
  const end = dot > at ? dot : path.length
  return `${path.slice(0, end)} (${n})${path.slice(end)}`
}

export interface Incoming {
  size: number
  // File.lastModified, in milliseconds.
  modified: number
}

export interface Taken extends Incoming {
  check: ReplaceCheck
}

const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`

// Only a file's own date may stand as "changed"; when it was uploaded is something else, and says so.
export const thereText = (check: ReplaceCheck) =>
  [
    formatBytes(check.size_bytes),
    check.modified_at ? `changed ${formatDateTime(check.modified_at)}` : `uploaded ${formatDateTime(check.stored_at)}`,
  ].join(' · ')

export const incomingText = (file: Incoming) =>
  [formatBytes(file.size), ...(file.modified > 0 ? [`changed ${formatDateTime(file.modified)}`] : [])].join(' · ')

export interface Note {
  tone: 'info' | 'warn'
  text: string
}

// What is known of one file; null: it is new content, and nothing speaks against it.
export const noteOf = ({ check }: Taken): Note | null =>
  !check.may_replace ? { tone: 'warn', text: `Can’t be replaced: ${check.refusal ?? 'you may not'}` }
  : check.same === 'now' ? { tone: 'info', text: 'The same content as the file here' }
  : check.same === 'earlier' ? { tone: 'warn', text: `This is the version from ${formatDateTime(check.same_since)}` }
  : check.older ? { tone: 'warn', text: 'Older than the file here' }
  : null

// What becomes of the content that is there. `large` of the files are larger than the trash may be.
export const keptNote = ({ kept, kept_seconds, low_space }: Where, files: number, large = 0): Note => {
  const what = files === 1 ? 'The file here' : 'The files here'
  const [stay, go, be, they] = files === 1 ? ['stays', 'goes', 'is', 'it'] : ['stay', 'go', 'are', 'they']
  if (kept === 'version') return { tone: 'info', text: `${what} ${stay} as an earlier version.` }
  if (kept !== 'trash') return { tone: 'warn', text: `This vault has no trash: ${what.toLowerCase()} ${be} gone for good once replaced.` }
  if (large >= files) return { tone: 'warn', text: `${what} ${be} too large for the trash, and gone for good once replaced.` }
  const early = low_space ? ` This server is low on disk space, so ${they} may leave the trash early.` : ''
  const lost = large ? ` ${count(large, 'file is', 'files are')} too large for it, and gone for good once replaced.` : ''
  return {
    tone: early || lost ? 'warn' : 'info',
    text: `${what} ${go} to the trash and can be restored for ${keepText(kept_seconds)}.${lost}${early}`,
  }
}

export interface Summary {
  replaceable: number
  same: number
  earlier: number
  older: number
  large: number // of those to be replaced: larger than the trash may be
  fixed: number // can't be replaced
}

export const summaryOf = (taken: readonly Taken[]): Summary => {
  const can = taken.filter(t => t.check.may_replace)
  return {
    replaceable: can.length,
    same: can.filter(t => t.check.same === 'now').length,
    earlier: can.filter(t => t.check.same === 'earlier').length,
    older: can.filter(t => t.check.same === null && t.check.older).length,
    large: can.filter(t => t.check.same !== 'now' && t.check.too_large).length,
    fixed: taken.length - can.length,
  }
}

export const titleOf = (taken: readonly Taken[]) =>
  taken.length === 1 ? `“${taken[0].check.name.split('/').at(-1)}” is already here` : `${count(taken.length, 'file')} are already here`

// For many files: what the list below them comes to, one sentence each.
export const summaryText = (s: Summary): Note[] => [
  ...(s.same ? [{ tone: 'info' as const, text: `${count(s.same, 'file has', 'files have')} the same content as now and won’t be sent again.` }] : []),
  ...(s.earlier ? [{ tone: 'warn' as const, text: `${count(s.earlier, 'file is', 'files are')} an earlier version of what is here.` }] : []),
  ...(s.older ? [{ tone: 'warn' as const, text: `${count(s.older, 'file is', 'files are')} older than what is here.` }] : []),
  ...(s.fixed ? [{ tone: 'warn' as const, text: `${count(s.fixed, 'file')} can’t replace what is here, and will be kept beside it.` }] : []),
]

// Without a question: what the upload did about names that were taken, for its line in the list of transfers. Null: nothing.
export const doneText = (taken: readonly Taken[], kept: Where['kept']): string | null => {
  const { replaceable, same, large, older, fixed } = summaryOf(taken)
  const lost = kept === 'nothing' ? replaceable - same : kept === 'trash' ? large : 0
  const where = kept === 'version' ? ', and kept what was here as earlier versions' : ', and put what was here into the trash'
  const parts = [
    ...(replaceable ? [`Replaced ${count(replaceable, 'file')}${lost === replaceable ? '' : where}.`] : []),
    ...(lost ? [`${lost < replaceable ? `The old content of ${count(lost, 'file')}` : lost === 1 ? 'Its old content' : 'Their old content'} is gone for good.`] : []),
    ...(older ? [`${count(older, 'file was', 'files were')} older than what was here.`] : []),
    ...(fixed ? [`${count(fixed, 'file')} couldn’t replace what is here, and ${fixed === 1 ? 'is' : 'are'} beside it.`] : []),
  ]
  return parts.length ? parts.join(' ') : null
}

export type Fate = { do: 'send' } | { do: 'nothing' } | { do: 'replace'; version: string } | { do: 'rename'; name: string }

// What an answer means for one file. What can't be replaced is kept beside it, as the window says.
export const fateOf = (check: ReplaceCheck, choice: Choice): Fate => {
  if (check.there === 'nothing') return { do: 'send' }
  if (choice === 'replace' && check.may_replace && check.content_version)
    return check.same === 'now' ? { do: 'nothing' } : { do: 'replace', version: check.content_version }
  return check.free_name ? { do: 'rename', name: check.free_name } : { do: 'send' }
}
