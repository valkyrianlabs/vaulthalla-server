// "Share through" (design/sharing/proxy-mirror.md): where a link or a gift opens. At one of this server's public addresses, or at one
// of a linked server that hands out its links. Pure: see linkAddress.test.ts.

export type Problem = 'unlinked' | 'update' | 'off' | 'asked' | 'declined' | 'no_address' | 'denied' | 'address_gone' | 'away' | 'stopped'

export interface Place {
  // The linked server; null: this one.
  node_id: string | null
  // null: whatever address the console is open at, as this server has none of its own.
  address: string | null
}

// One entry of share.through.options.
export interface ThroughServer {
  node_id: string | null
  peer: number | null
  name: string
  addresses: string[]
  problem: Problem | null
  message: string | null
  fix: 'allow' | 'add_address' | null
}

// How a link that exists stands with its place (ShareThrough).
export interface Standing extends Place {
  name: string
  problem: Problem | null
  message: string | null
}

export const hostOf = (url: string) => new URL(url).host

// A host only people in the same network reach: a name without a dot, *.local and the like, or a private address.
export const isLocalHost = (host: string) => {
  const name = host.replace(/:\d+$/, '').replace(/^\[|\]$/g, '').toLowerCase()
  if (name.includes(':')) return name === '::1' || /^f[cd]|^fe[89ab]/.test(name)
  const ip = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(name)
  if (!ip) return !name.includes('.') || /\.(local|localhost|lan|home|internal|test|home\.arpa)$/.test(name)
  const [a, b] = [Number(ip[1]), Number(ip[2])]
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b < 128)
}

// A place as the value of a menu entry. An address has no space.
export const keyOf = (p: Place) => `${p.node_id ?? ''} ${p.address ?? ''}`

export interface Entry extends Place {
  key: string
  label: string
  disabled: boolean
}
export interface Group {
  node_id: string | null
  label: string
  entries: Entry[]
}

// Why a server can't be picked, short enough for a menu.
const SHORT: Record<Problem, string> = {
  unlinked: 'not linked any more',
  update: 'needs an update',
  off: 'not allowed yet',
  asked: 'waiting for an answer there',
  declined: 'switched off there',
  no_address: 'has no public address',
  stopped: 'stopped there',
  denied: 'you may not share this way',
  address_gone: 'not its address any more',
  away: 'not connected right now',
}

const entry = (place: Place, label: string, disabled = false): Entry => ({ ...place, key: keyOf(place), label, disabled })

// The menu, a group for each server and a line for each address. What `current` has now is in it even when nobody could pick it
// any more. `host`: where the console is open, which a link gets when this server has no address of its own.
export const groupsOf = (servers: ThroughServer[], host: string, current?: Standing | null): Group[] => {
  const groups = servers.map((s): Group => {
    const mine = s.node_id === null
    const why = s.problem ? ` (${SHORT[s.problem]})` : ''
    return {
      node_id: s.node_id,
      label: mine ? `This server (${s.name})` : s.name,
      entries:
        s.addresses.length ? s.addresses.map(address => entry({ node_id: s.node_id, address }, `${hostOf(address)}${why}`, Boolean(s.problem)))
        : mine ? [entry({ node_id: null, address: null }, isLocalHost(host) ? 'Only in your network' : `${host}, which you use now`)]
        : [entry({ node_id: s.node_id, address: null }, why ? why.slice(2, -1).replace(/^./, c => c.toUpperCase()) : 'Not available', true)],
    }
  })
  if (!current) return groups
  const key = keyOf(current)
  const label = `${current.address ? hostOf(current.address) : current.name}${current.problem ? ` (${SHORT[current.problem]})` : ''}`
  const own = groups.find(g => g.node_id === current.node_id)
  if (!own) return [...groups, { node_id: current.node_id, label: current.name, entries: [entry(current, label)] }]
  const has = own.entries.find(e => e.key === key)
  // It has it already, so it can stay where it is.
  if (has) has.disabled = false
  else own.entries.push(entry(current, label))
  return groups
}

const usable = (groups: Group[]) => groups.flatMap(g => g.entries).filter(e => !e.disabled)

// What a new link starts with. What was chosen last, else the first address people can reach: this server's own, or a linked one's.
export const startsAt = (groups: Group[], last: string | null): Entry | undefined => {
  const open = usable(groups)
  return open.find(e => e.key === last) ?? open.find(e => e.address) ?? open[0]
}

// Whether there is anything to choose or to say: with one address there is only that one.
export const isChoice = (groups: Group[]) => groups.length > 1 || usable(groups).length > 1

// The address to copy. No origin: this server has no public one, so it is the one the console is open at.
export const addressOf = ({ origin, url_path }: { origin?: string | null; url_path: string }) =>
  typeof window === 'undefined' ? url_path : new URL(url_path, origin ?? window.location.origin).toString()
