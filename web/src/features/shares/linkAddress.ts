// Where a link opens (design/sharing/links.md): at this server's public address, or at a linked server's that hands out its
// links. Pure: see linkAddress.test.ts.

export interface LinkServer {
  node_id: string
  name: string
  url: string | null
  share_links?: boolean
}

export interface LinkOptions {
  // This server's public address (sharing.public_url).
  origin: string | null
  servers: LinkServer[]
  // The vaults whose files the caller may send through them.
  server_vaults: number[]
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

// The linked servers a link of this vault can be given to, and the one it has even when it can't any more.
export const serversFor = (options: LinkOptions | undefined, vaultId: number, current?: LinkServer | null) => {
  const now = options?.server_vaults.includes(vaultId) ? options.servers : []
  return current && !now.some(s => s.node_id === current.node_id) ? [...now, current] : now
}

// The node id a new link starts with; '' is this server. What the person chose last, else an address people can reach: this
// server's own, or the first linked server's that has one.
export const startsAt = (options: LinkOptions | undefined, servers: LinkServer[], last: string | null) => {
  if (last !== null && (last === '' || servers.some(s => s.node_id === last && s.url))) return last
  return options?.origin ? '' : (servers.find(s => s.url)?.node_id ?? '')
}

// The address to copy. No origin: this server has no public one, so it is the one the console is open at.
export const addressOf = ({ origin, url_path }: { origin?: string | null; url_path: string }) =>
  typeof window === 'undefined' ? url_path : new URL(url_path, origin ?? window.location.origin).toString()
