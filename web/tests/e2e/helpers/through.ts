// Scripted answers of "Share through" (share.through.options, ShareThrough), shared by the specs of links, gifts and linked servers.

export const VPS = 'b1c2d3e4-node'
export const HOME = 'a0b1c2d3-home'

export const thisServer = (over: Record<string, unknown> = {}) => ({ node_id: null, peer: null, name: 'home', addresses: [], problem: null, message: null, fix: null, ...over })
export const vps = (over: Record<string, unknown> = {}) => ({ node_id: VPS, peer: 3, name: 'vps', addresses: ['https://files.example.com', 'https://files.example.org'], problem: null, message: null, fix: null, ...over })
export const servers = (...list: Record<string, unknown>[]) => ({ data: { servers: list } })

// Where a link opens: at this server's own network, unless told otherwise.
export const standing = (over: Record<string, unknown> = {}) => ({ node_id: null, name: 'home', address: null, problem: null, message: null, ...over })
export const atVps = (over: Record<string, unknown> = {}) => standing({ node_id: VPS, name: 'vps', address: 'https://files.example.com', ...over })

export const key = (node: string | null, address: string | null) => `${node ?? ''} ${address ?? ''}`
