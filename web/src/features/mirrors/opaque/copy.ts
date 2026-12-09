// Every sentence of the console's opaque copies (#554): a vault offered to a linked server, which holds it as
// ciphertext only. In one place so the working term "opaque copy" can be renamed in one pass (#555) and copy.test.ts
// can hold it to what this slice does: the offer handshake, no data yet. Pure (no React).

export const OPAQUE_MIRROR_COPY = {
  title: 'Opaque copies',
  description:
    'A linked server holds a vault as ciphertext only: no keys, names or paths. The vault’s key owner offers it; a super admin on the other server accepts. No data flows to an opaque copy yet.',
  pendingTitle: 'Opaque copies offered to this server',
  pendingDescription: 'A linked server asks this server to hold one of its vaults as ciphertext only. Nothing is accepted on its own.',
  linksTitle: 'Offers and links',

  boundary:
    'This server would hold its ciphertext, sizes, hashes, its display name and the key owner’s node id and key fingerprint. It never gets the vault’s keys, file names or paths.',
  noDataYet: 'No data flows to an opaque copy yet: accepting creates an empty opaque vault here.',

  accept: 'Accept',
  decline: 'Decline',
  cancel: 'Cancel offer',
  keepOffer: 'Keep the offer',

  acceptTitle: (name: string) => `Hold “${name}” as an opaque copy?`,
  acceptBody: (server: string) =>
    `${server} keeps the keys. This server would hold its ciphertext, sizes, hashes, display name and ${server}’s node id and key fingerprint; never its keys, file names or paths. No data flows yet: an empty opaque vault is created here.`,
  declineTitle: (name: string) => `Decline the opaque copy of “${name}”?`,
  declineBody: (server: string) => `${server} is told. Nothing is created here.`,
  cancelTitle: (name: string) => `Cancel the offer of “${name}”?`,
  cancelBody: (server: string) => `${server} is told and removes the offer there too.`,

  accepted: (name: string) => `Accepted: “${name}” is hosted here as an opaque copy`,
  acceptedHint: 'It is empty until data flows to it, which a later release adds.',
  declined: (name: string) => `Declined the opaque copy of “${name}”`,
  cancelled: (name: string) => `Cancelled the offer of “${name}”`,
  acceptFailed: 'The opaque copy could not be accepted.',
  declineFailed: 'The opaque copy could not be declined.',
  cancelFailed: 'The offer could not be cancelled.',

  offeredBy: (server: string) => `offered by ${server}`,
  offeredTo: (server: string) => `offered to ${server}`,
  heldBy: (server: string) => `held by ${server}`,
  heldFor: (server: string) => `held here for ${server}`,
  size: (bytes: string) => `${bytes} when offered`,
  retention: (n: number) => `keeps ${n} manifest generation${n === 1 ? '' : 's'}`,
  fingerprint: (fp: string) => `key ${fp.slice(0, 16)}…`,
  expires: (when: string) => `expires ${when}`,
  unnamedServer: 'A linked server',

  stateOffered: 'Waiting for the other server',
  statePending: 'Waiting for you',
  stateLinked: 'Linked',
  stateDeclined: 'Declined',
  stateCancelled: 'Cancelled',
  stateExpired: 'Expired',
  stateFailed: 'Failed',
  notToldYet: 'not told yet',
} as const

export const allCopy = (): string[] =>
  Object.values(OPAQUE_MIRROR_COPY).flatMap(v => (typeof v === 'string' ? [v] : []))
