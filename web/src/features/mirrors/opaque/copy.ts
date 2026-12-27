// Every sentence of the console's opaque copies (#554): a vault offered to a linked server, which holds it as
// ciphertext only, in the terms settled by #555 (design/encryption/04-opaque-vaults.md §2). In one place so
// model.test.ts can hold it to what is built: the offer handshake and publishing (in the background after changes, and
// sync now; no version or snapshot history), offering, ending and removing a copy. Recovering from a copy is the
// command line's (the server refuses a browser). Pure (no React).
import { OPAQUE_OFFER_LABEL } from './links.ts'

export const OPAQUE_MIRROR_COPY = {
  title: 'Opaque copies',
  description:
    'A linked server holds a vault as ciphertext only: no usable keys, names or paths. The vault’s key owner offers it; a super admin on the other server accepts; the key owner then publishes the vault’s encrypted files and manifest to it, and again after every change.',
  pendingTitle: 'Opaque copies offered to this server',
  pendingDescription: 'A linked server asks this server to hold one of its vaults as ciphertext only. Nothing is accepted on its own.',
  linksTitle: 'Offers and links',

  boundary:
    'This server would hold its ciphertext, sizes, hashes, its display name and the key owner’s node id and key fingerprint. It never gets the vault’s keys in any form it can use, its file names or paths.',
  noDataYet: 'Accepting creates an empty opaque vault here; the key owner then publishes to it.',

  accept: 'Accept',
  decline: 'Decline',
  cancel: 'Cancel offer',
  keepOffer: 'Keep the offer',

  acceptTitle: (name: string) => `Hold “${name}” as an opaque copy?`,
  acceptBody: (server: string) =>
    `${server} keeps the keys. This server would hold its ciphertext, sizes, hashes, display name and ${server}’s node id and key fingerprint, and no usable keys, file names or paths. An empty opaque vault is created here, and ${server} publishes to it.`,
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
  reasonRolledBack: 'the server serves an older state than it was sent: end the copy, remove it there, then offer the vault again',
  reasonDiverged: 'the server holds another chain: end the copy, remove it there, then offer the vault again',
  incompleteFrom: (through: number) =>
    `Generations up to ${through} on the copy lack content this server no longer had when they were sent: only generation ${through + 1} and later are restorable in full from it.`,
  incompleteAll: (through: number) =>
    `Generations up to ${through} on the copy may lack content this server did not send it: none it holds is restorable in full until the next sync completes its newest.`,

  // Offering a vault (the key owner's side; the route's trigger label lives in links.ts).
  offerOpen: OPAQUE_OFFER_LABEL,
  offerTitle: 'Offer a vault as an opaque copy',
  offerDescription:
    'A linked server holds the vault as ciphertext only. This server keeps the keys and publishes every change to it; a super admin there accepts or declines.',
  offerVault: 'Vault',
  offerVaultHint: 'One of this server’s own vaults. A copy of another server’s vault held here can’t be offered.',
  offerVaultNone: 'No vault here can be offered.',
  offerServer: 'Linked server',
  offerServerHint: 'Only a connected server whose version can hold opaque copies.',
  offerChoose: 'Choose…',
  offerUnavailable: (server: string) => `${server} (unavailable)`,
  offerUnavailableTitle: 'Not available for this vault:',
  whyLinkDown: 'the link is down; offer it once the server is connected again',
  whyNoFeature: 'it runs a version that can’t hold opaque copies; upgrade it first',
  whyHolds: 'it already holds this vault, as a mirror or an opaque copy',
  whyRevoked: 'the link was revoked; link the server again first',
  offerRetention: 'Manifest generations to keep (optional)',
  offerRetentionHint: 'Blank keeps this server’s default. The other server may keep fewer if its own limit is lower.',
  offerRetentionInvalid: 'A whole number from 1 to 1000, or blank.',
  offerHoldsTitle: (server: string) => `What ${server} will hold`,
  offerHolds: [
    'The vault’s encrypted files and its encrypted manifest, which lists them sealed under the vault’s keys',
    'The vault’s display name, its total size and object counts, and each object’s size',
    'The same identifier for a file from one version to the next, so it can tell that a file changed, never how',
    'The vault’s key version numbers, and when changes happen',
    'The vault’s recovery envelopes, as an encrypted bucket holds them: useless without your recovery kit',
    'This server’s node id and key fingerprint',
  ],
  offerNeverTitle: (server: string) => `What ${server} never gets`,
  offerNever: ['The vault’s keys, in any form it can use', 'File and folder names, paths or contents'],
  offerHistory: 'Version and snapshot history are not part of a copy: it holds the vault’s current files only.',
  offerSubmit: 'Offer copy',
  offered: (name: string, server: string) => `Offered “${name}” to ${server} as an opaque copy`,
  offeredHint: 'It waits for a super admin there to accept it. Unanswered offers expire after 7 days.',
  offerFailed: 'The vault could not be offered.',

  // Ending an accepted copy (the key owner's side): two explicit choices, none chosen for you.
  end: 'End copy',
  endTitle: (name: string) => `End the opaque copy of “${name}”?`,
  endBody: (server: string) =>
    `Publishing to ${server} stops at once. The copy shows as Ending until ${server} is told, which is retried while it is unreachable.`,
  endLegend: (server: string) => `What should ${server} do with its copy?`,
  endRemove: 'Remove it there',
  endRemoveHint: (server: string) =>
    `${server} deletes the copy once it is told, and the vault can no longer be recovered from it; this can’t be undone.`,
  endKeep: 'Keep it there, closed',
  endKeepHint: (server: string) =>
    `${server} keeps the ciphertext, closed so that nothing reads or writes it, until its operator removes it; until then this vault can’t be offered to ${server} again.`,
  endConfirm: 'End copy',
  keepCopying: 'Keep publishing',
  endStarted: (name: string) => `Ending the opaque copy of “${name}”`,
  endFailed: 'The copy could not be ended.',

  // The server's typed refusals, in words (any other is shown with the server's own sentence and its code).
  refused: {
    opaque_not_key_owner: 'Only the server that owns a vault’s keys can offer it: this vault is held here for another server.',
    vault_pending_deletion: 'The vault is scheduled for deletion. Restore it before offering it.',
    vault_unavailable: 'The vault has no permanent id on this server yet, so it can’t be offered.',
    opaque_already_held: 'That server already holds this vault, as a mirror or an opaque copy, or has an offer of it open.',
    legacy_content: 'The vault still holds files in an older format. An opaque copy holds only the current format: let the format conversion finish first.',
    opaque_bucket_only_files: 'Some of the vault’s files may be in its bucket only. In a hybrid vault, store everything on disk first; switch the sync strategy Cache to Sync or Mirror.',
    peer_not_linked: 'That server is no longer linked. Link it again first.',
    peer_link_down: 'The link to that server is down. Offer the copy once it is connected again.',
    opaque_not_supported: 'That server runs a version that can’t hold opaque copies. Upgrade it first.',
    opaque_offer_not_pending: 'That offer is no longer waiting for an answer.',
    opaque_fingerprint_mismatch: 'The offer names a key this server did not pin when the servers were linked, so it can’t be accepted.',
    opaque_vault_exists: 'This server already holds that vault, or another server’s offer of it is open. A copy kept after its link ended has to be removed first.',
    opaque_no_space: 'This server has no room for the copy.',
    opaque_copy_held: 'That copy was accepted already: end it instead.',
    opaque_offer_finished: 'That offer has finished already.',
    opaque_offer_open: 'That offer has not been accepted yet: cancel it instead.',
    opaque_copy_ending: 'That copy is being ended with the other choice already.',
    opaque_copy_ended: 'That copy has ended already, with the other choice.',
    opaque_copy_not_held: 'No copy is held here for that link any more.',
    opaque_vault_busy: 'The copy is being dumped on this server. Try again once the dump has finished.',
    opaque_not_linked: 'That copy is not accepted, or has ended.',
  } as Readonly<Record<string, string>>,
  refusedOfferOpenHere: 'That offer has not been accepted: decline it instead.',
} as const

// Every fixed sentence: the plain strings, the lists and the refusals (the templates are tested where they are used).
export const allCopy = (): string[] =>
  Object.values(OPAQUE_MIRROR_COPY).flatMap((v): string[] =>
    typeof v === 'string' ? [v]
    : Array.isArray(v) ? [...(v as readonly string[])]
    : typeof v === 'object' ? Object.values(v as Record<string, string>)
    : [],
  )
