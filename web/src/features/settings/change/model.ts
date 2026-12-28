import type { WsContract } from '../../../util/generated/wsContract.ts'

// Changing a setting step by step: which step comes next, what the sentence says, and what somebody means by what they
// type. Topics, settings, questions and texts are the server's (settings.change.get, core/src/ops/SettingsChangeList.cpp).

export type Catalog = WsContract['settings.change.get']['response']
export type Topic = Catalog['topics'][number]
export type Part = Catalog['parts'][number]
export type Vault = Catalog['vaults'][number]
export type Question = WsContract['settings.change.question']['response']['question']
export type Review = WsContract['settings.change.review']['response']

export const ONE_VAULT = 'vault'
export const ALL = 'all'

// What was picked so far, as the address has it. `vault`: ALL, or a vault's id.
export type Picked = { topic?: string; part?: string; vault?: string; choice?: string; amount?: string }
export type Step = 'topic' | 'part' | 'vault' | 'question' | 'amount' | 'review'
const ORDER = ['topic', 'part', 'vault', 'choice', 'amount'] as const

export const partOf = (catalog: Catalog, id?: string): Part | undefined => catalog.parts.find(p => p.id === id)
export const vaultOf = (catalog: Catalog, id?: string): Vault | undefined => catalog.vaults.find(v => String(v.id) === id)
const setOf = (vault: Vault, part: string) => vault.parts.find(p => p.id === part)

// The vaults a setting can be changed for by itself.
export const vaultsFor = (catalog: Catalog, part: Part): Vault[] => catalog.vaults.filter(v => setOf(v, part.id))

// Which settings the second question offers: those of the topic, or everything the chosen vault has of its own.
export const partsFor = (catalog: Catalog, picked: Picked): Part[] => {
  if (picked.topic !== ONE_VAULT) return catalog.parts.filter(p => p.topic === picked.topic)
  const vault = vaultOf(catalog, picked.vault)
  return vault ? catalog.parts.filter(p => setOf(vault, p.id)) : []
}

export const answerOf = (catalog: Catalog, part: Part, picked: Picked): string => {
  const vault = vaultOf(catalog, picked.vault)
  if (vault) return setOf(vault, part.id)?.answer ?? ''
  if (part.server) return part.answer
  const vaults = vaultsFor(catalog, part)
  return vaults.length === 1 ? setOf(vaults[0], part.id)!.answer : 'Each vault has its own'
}

// Fills in what there is only one answer to, and says what to ask next. What isn't there (an old link) is dropped.
export const next = (catalog: Catalog, wanted: Picked): { picked: Picked; step: Step } => {
  const picked: Picked = { ...wanted }
  if (picked.vault && picked.vault !== ALL && !vaultOf(catalog, picked.vault)) return { picked: {}, step: 'topic' }
  if (!catalog.topics.some(t => t.id === picked.topic)) delete picked.topic
  if (picked.part && !partOf(catalog, picked.part)) return { picked: {}, step: 'topic' }
  if (!picked.part) {
    if (!picked.topic) return { picked: {}, step: 'topic' }
    if (picked.topic === ONE_VAULT && !picked.vault) {
      if (catalog.vaults.length !== 1) return { picked: { topic: picked.topic }, step: 'vault' }
      picked.vault = String(catalog.vaults[0].id)
    }
    const parts = partsFor(catalog, picked)
    if (parts.length !== 1) return { picked: { topic: picked.topic, vault: picked.vault }, step: 'part' }
    picked.part = parts[0].id
  }
  const part = partOf(catalog, picked.part)!
  const vaults = vaultsFor(catalog, part)
  // An old link: this vault doesn't have the setting, or no vault has one of its own.
  if (picked.vault && !(picked.vault === ALL ? part.server : vaults.some(v => String(v.id) === picked.vault))) delete picked.vault
  if (!picked.vault) {
    // Without a vault that goes its own way, there is nothing to tell apart: the server's setting is the one.
    if (part.server && (vaults.length === 0 || (vaults.length === 1 && !setOf(vaults[0], part.id)!.own))) picked.vault = ALL
    else if (!part.server && vaults.length === 1) picked.vault = String(vaults[0].id)
    else return { picked: { topic: picked.topic, part: picked.part }, step: 'vault' }
  }
  if (!picked.choice) return { picked, step: 'question' }
  if (part.id === 'cost_warning' && picked.choice === 'on' && !picked.amount) return { picked, step: 'amount' }
  return { picked, step: 'review' }
}

// Back to before `key` was picked, and everything after it.
export const before = (picked: Picked, key: keyof Picked): Picked => {
  // "Just one vault" asks for the vault first.
  const order: readonly (keyof Picked)[] = picked.topic === ONE_VAULT ? ['topic', 'vault', 'part', 'choice', 'amount'] : ORDER
  return Object.fromEntries(order.slice(0, order.indexOf(key)).map(k => [k, picked[k]]).filter(([, v]) => v !== undefined))
}

export type Crumb = { key: keyof Picked; text: string }

// "I'd like to change" + these, the ones somebody picked and can pick again. A step that was skipped isn't said.
export const sentence = (catalog: Catalog, picked: Picked, choiceTitle?: string): Crumb[] => {
  const out: Crumb[] = []
  const topic = catalog.topics.find(t => t.id === picked.topic)
  const part = partOf(catalog, picked.part)
  const vault = vaultOf(catalog, picked.vault)
  const alone = topic && topic.id !== ONE_VAULT && partsFor(catalog, { topic: topic.id }).length === 1
  if (topic && !(alone && part)) out.push({ key: 'topic', text: topic.say })
  const where = vault ? [{ key: 'vault' as const, text: `“${vault.name}”` }] : picked.vault === ALL && part && vaultsFor(catalog, part).length ? [{ key: 'vault' as const, text: 'in all vaults' }] : []
  const what = part ? [{ key: alone ? ('topic' as const) : ('part' as const), text: part.say }] : []
  out.push(...(topic?.id === ONE_VAULT ? [...where, ...what] : [...what, ...where]))
  if (picked.choice && choiceTitle) out.push({ key: 'choice', text: choiceTitle.charAt(0).toLowerCase() + choiceTitle.slice(1) })
  if (picked.amount) out.push({ key: 'amount', text: `above ${picked.amount} dollars` })
  return out
}

const words = (text: string) => text.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean)
const begins = (any: string[], typed: string) => any.some(w => w.startsWith(typed))

// As ops::settings_change::search (where a setting's id or whole name means it alone): every word typed has to begin a word of the setting.
// Those whose name fits come first.
export const search = (catalog: Catalog, typed: string): Part[] => {
  const wanted = words(typed)
  if (!wanted.length) return []
  const named: Part[] = []
  const others: Part[] = []
  for (const part of catalog.parts) {
    const name = words(part.name)
    const more = words(`${part.words} ${part.say} ${catalog.topics.find(t => t.id === part.topic)?.title ?? ''}`)
    if (wanted.every(w => begins(name, w))) named.push(part)
    else if (wanted.every(w => begins(name, w) || begins(more, w))) others.push(part)
  }
  return [...named, ...others]
}

export const searchVaults = (catalog: Catalog, typed: string): Vault[] => {
  const wanted = words(typed)
  return wanted.length ? catalog.vaults.filter(v => wanted.every(w => begins(words(v.name), w))) : []
}
