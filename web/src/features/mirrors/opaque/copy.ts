// Every sentence of the console's opaque copies (#554): a vault offered to a linked server, which holds it as
// ciphertext only. In one place so the working term "opaque copy" can be renamed in one pass (#555) and model.test.ts
// can hold it to what is built: the offer handshake and publishing (in the background after changes, and sync now; no
// version or snapshot history). Pure (no React).

export const OPAQUE_MIRROR_COPY = {
  title: 'Opaque copies',
  description:
    'A linked server holds a vault as ciphertext only: no keys, names or paths. The vault’s key owner offers it; a super admin on the other server accepts; the key owner then publishes the vault’s encrypted files and manifest to it, and again after every change.',
  pendingTitle: 'Opaque copies offered to this server',
  pendingDescription: 'A linked server asks this server to hold one of its vaults as ciphertext only. Nothing is accepted on its own.',
  linksTitle: 'Offers and links',

  boundary:
    'This server would hold its ciphertext, sizes, hashes, its display name and the key owner’s node id and key fingerprint. It never gets the vault’s keys, file names or paths.',
  noDataYet: 'Accepting creates an empty opaque vault here; the key owner then publishes to it.',

  accept: 'Accept',
  decline: 'Decline',
  cancel: 'Cancel offer',
  keepOffer: 'Keep the offer',

  acceptTitle: (name: string) => `Hold “${name}” as an opaque copy?`,
  acceptBody: (server: string) =>
    `${server} keeps the keys. This server would hold its ciphertext, sizes, hashes, display name and ${server}’s node id and key fingerprint; never its keys, file names or paths. An empty opaque vault is created here, and ${server} publishes to it.`,
  declineTitle: (name: string) => `Decline the opaque copy of “${name}”?`,
  declineBody: (server: string) => `${server} is told. Nothing is created here.`,
  cancelTitle: (name: string) => `Cancel the offer of “${name}”?`,
  cancelBody: (server: string) => `${server} is told and removes the offer there too.`,

  accepted: (name: string) => `Accepted: “${name}” is hosted here as an opaque copy`,
  acceptedHint: 'It is empty until its key owner publishes to it.',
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
  stateEnding: 'Ending',
  stateEnded: 'Ended',
  stateRemoved: 'Removed',
  endingNote: (removing: boolean) =>
    removing ?
      'Ended: nothing is published to it. The other server deletes its copy once it is told.'
    : 'Ended: nothing is published to it. The other server keeps its copy, closed, once it is told.',
  keptNote: 'Its link ended: the copy is kept here, closed (nothing reads or writes it), until you remove it.',
  remove: 'Remove copy',
  removeTitle: (name: string) => `Remove the opaque copy of “${name}”?`,
  removeBody: (server: string) =>
    `Its ciphertext is deleted from this server. ${server} is told if it still publishes to it. This can’t be undone.`,
  removed: (name: string) => `Removed the opaque copy of “${name}”`,
  removeFailed: 'The copy could not be removed.',
  notToldYet: 'not told yet',

  // Publishing to an accepted copy (the core's side).
  syncNow: 'Sync now',
  syncStarted: (name: string) => `Publishing “${name}” to its opaque copy`,
  syncFailed: 'Publishing could not be started.',
  publishNever: 'Never published',
  publishPublishing: 'Publishing',
  publishCurrent: 'Up to date',
  publishBehind: 'Behind',
  publishFailed: 'Publishing failed',
  generation: (held: number, newest: number | null) =>
    newest && newest !== held ? `generation ${held} of ${newest}` : `generation ${held}`,
  lastPublished: (when: string) => `last published ${when}`,
  sent: (objects: number, bytes: string) => `${objects} object${objects === 1 ? '' : 's'}, ${bytes} sent`,
  retryAfter: (when: string) => `retries ${when}`,
  nextAttempt: (when: string, attempts: number) =>
    `next attempt ${when}${attempts > 1 ? ` (${attempts} failed in a row)` : ''}`,
  lastError: (detail: string) => `Last error: ${detail}`,
  needsPerson: 'Not retried on its own: fix the cause, then Sync now.',
  history: 'Version and snapshot history are not included: the copy holds the vault’s current files only.',
  reasonHostBusy: 'the copy is busy (being dumped there)',
  reasonLinkDown: 'the link to the server is down',
  reasonUnreachable: 'the server did not answer',
  reasonNothing: 'nothing to publish yet',
  reasonContentChanged: 'content changed while it was sent; publishing again',
  reasonGenerationRefused: 'the server refused a generation; retrying',
  reasonPublishError: 'this server could not publish; retrying',
  reasonCopyMissing: 'the server no longer holds the copy',
  reasonPeerRevoked: 'the link to the server was revoked',
  reasonRolledBack: 'the server serves an older state than it was sent: end the copy with --remove-copy, then offer the vault again',
  reasonDiverged: 'the server holds another chain: end the copy with --remove-copy, then offer the vault again',
  incompleteFrom: (through: number) =>
    `Generations up to ${through} on the copy lack content this server no longer had when they were sent: only generation ${through + 1} and later are restorable in full from it.`,
  incompleteAll: (through: number) =>
    `Generations up to ${through} on the copy may lack content this server did not send it: none it holds is restorable in full until the next sync completes its newest.`,
} as const

export const allCopy = (): string[] =>
  Object.values(OPAQUE_MIRROR_COPY).flatMap(v => (typeof v === 'string' ? [v] : []))
