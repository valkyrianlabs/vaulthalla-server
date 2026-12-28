import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import type { Answer, Frame } from './scriptedWs'

// settings.change.*, scripted: three vaults, one with a time of its own and a bucket others can write to. The questions
// about the whole server are the setup guide's (fixtures/setupGuide.json, what a server answers); topics and settings are
// what core/src/ops/SettingsChangeList.cpp sends (fixtures/settingsChange.json).

type Choice = { id: string; title: string; text: string; unavailable: string }
type Question = { id: string; name: string; title: string; text: string; keep_in_mind: string; applies: string; keys: string[]; choices: Choice[]; recommended: string; current: string; preselected: string; answer: string; answered: boolean; value: string | null }
type VaultPart = { id: string; answer: string; own: boolean }
type Vault = { id: number; name: string; parts: VaultPart[] }
type Part = { id: string; topic: string; name: string; say: string; words: string; server: boolean; vault: boolean; answer: string }

const read = (name: string) => JSON.parse(readFileSync(resolve(__dirname, `../fixtures/${name}`), 'utf8'))
const HOURS: Record<string, number> = { off: 0, hours_2: 2, day: 24, week: 168 }

export const changeServer = (over: { vaults?: Vault[] } = {}) => {
  const { topics, parts } = read('settingsChange.json') as { topics: unknown[]; parts: Part[] }
  const server = (read('setupGuide.json').steps as { questions: Question[] }[]).flatMap(s => s.questions)
  const vaults: Vault[] = over.vaults ?? [
    { id: 4, name: 'Documents', parts: [{ id: 'trash', answer: 'Like the whole server: One day', own: false }, { id: 'versions', answer: 'The last 10', own: true }, { id: 'place', answer: 'On this server', own: true }] },
    { id: 7, name: 'Photos', parts: [{ id: 'trash', answer: 'One week', own: true }, { id: 'versions', answer: 'Off', own: true }, { id: 'conflicts', answer: 'The later one', own: true }, { id: 'place', answer: 'In a bucket as well', own: true }] },
    { id: 9, name: 'Projects', parts: [{ id: 'trash', answer: 'Like the whole server: One day', own: false }, { id: 'versions', answer: 'Off', own: true }, { id: 'place', answer: 'On this server', own: true }] },
  ]
  for (const p of parts) p.answer = server.find(q => q.id === p.id && p.server)?.answer ?? ''
  const undos = new Map<string, () => void>()
  const saves: Record<string, unknown>[] = []

  // Not the guide's: where one vault's files are, as core/src/ops/SettingsChange.cpp asks it.
  const place = (vault: Vault): Question => {
    const bucket = vault.parts.find(x => x.id === 'place')!.answer !== 'On this server'
    return {
      id: 'place', name: 'Where its files are', title: `Where should “${vault.name}” keep its files?`,
      text: 'On this server alone, or with a provider such as AWS or Cloudflare R2 as well.',
      keep_in_mind: 'On this server alone, its disk holds the only copy, unless you back it up.', applies: '', keys: [],
      choices: [
        { id: 'disk', title: 'On this server', text: 'Encrypted on its own disk.', unavailable: bucket ? 'A bucket is taken off in the vault’s settings, under its remote storage.' : '' },
        { id: 'bucket', title: 'In a bucket as well', text: 'You need an account with a provider.', unavailable: '' },
      ],
      recommended: '', current: bucket ? 'bucket' : 'disk', preselected: '', answer: bucket ? 'In a bucket as well' : 'On this server', answered: true, value: null,
    }
  }
  const questionOf = (p: Record<string, unknown>): Question => {
    const vault = vaults.find(v => v.id === p.vault_id)
    if (vault && p.part === 'place') return place(vault)
    const q = structuredClone(server.find(x => x.id === p.part)!) as Question
    if (!vault) return { ...q, preselected: q.current }
    const set = vault.parts.find(x => x.id === p.part)!
    q.title = p.part === 'trash' ? `How long should “${vault.name}” keep deleted files?` : `Keep earlier versions of the files in “${vault.name}”?`
    q.keys = []
    if (p.part === 'trash') q.choices.unshift({ id: 'server', title: 'Like the whole server', text: 'Now: One day. It follows when that changes.', unavailable: '' })
    q.recommended = p.part === 'trash' ? 'server' : 'no'
    q.current = set.own ? (q.choices.find(c => c.title === set.answer || (c.id === 'no' && set.answer === 'Off'))?.id ?? '') : 'server'
    q.answer = set.answer
    return q
  }
  const reviewOf = (p: Record<string, unknown>) => {
    const q = questionOf(p)
    const same = q.current === p.choice && (!p.value || p.value === q.value)
    const shorter = p.part === 'trash' && HOURS[String(p.choice)] < HOURS[q.current]
    const to = p.part === 'cost_warning' && p.choice === 'on' ? `Above ${p.value} dollars a month` : q.choices.find(c => c.id === p.choice)!.title
    return {
      part: p.part, vault_id: p.vault_id ?? null, from: q.answer, to, same,
      gone: shorter ? 'Files will stay in the trash for 2 hours instead of 24 hours, in every vault without a time of its own. 3 files (12 MB) have been in it for longer, and go with the next sync. That can’t be undone.' : null,
      effects: same ? [] : [...(shorter || !q.applies ? [] : [`${q.applies}.`]), ...(p.part === 'trash' && !p.vault_id ? ['“Photos” has a time of its own and keeps it.'] : [])],
    }
  }
  const set = (p: Record<string, unknown>, choice: string, answer: string) => {
    const vault = vaults.find(v => v.id === p.vault_id)
    if (vault) {
      const own = vault.parts.find(x => x.id === p.part)!
      own.answer = answer
      own.own = choice !== 'server'
      return
    }
    const q = server.find(x => x.id === p.part)!
    q.current = choice
    q.answer = answer
    if (p.value) q.value = String(p.value)
    parts.find(x => x.id === p.part)!.answer = answer
  }

  const answer = (frame: Frame): Answer | undefined => {
    const p = frame.payload ?? {}
    switch (frame.command) {
      case 'meta.hello':
        return { data: { capabilities: ['setup.guide', 'settings.change'], commands: [], server: {}, protocol: {} } }
      case 'settings.change.get':
        return { data: { topics, parts, vaults } }
      case 'settings.change.question':
        return { data: { question: questionOf(p) } }
      case 'settings.change.review':
        return { data: reviewOf(p) }
      case 'settings.change.save': {
        const review = reviewOf(p)
        if (review.gone && !p.confirm) return { error: review.gone, code: 'trash_keep_less' }
        const was = questionOf(p)
        set(p, String(p.choice), review.to)
        saves.push(p)
        const undo = review.gone ? null : `undo-${saves.length}`
        if (undo) undos.set(undo, () => set({ ...p, value: was.value }, was.current, was.answer))
        return { data: { part: p.part, vault_id: p.vault_id ?? null, from: review.from, to: review.to, undo } }
      }
      case 'settings.change.undo': {
        const back = undos.get(String(p.undo))
        if (!back) return { error: 'this can’t be undone any more. Change it again instead', code: 'not_found' }
        const last = saves.at(-1)!
        const from = questionOf(last).answer
        back()
        return { data: { part: last.part, vault_id: last.vault_id ?? null, from, to: questionOf(last).answer, undo: null } }
      }
    }
    return undefined
  }
  return { answer, saves, vaults, server }
}
