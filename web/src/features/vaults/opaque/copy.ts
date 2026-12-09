// Every sentence of the console's opaque vault view (#553): vaults this server hosts as ciphertext only, for a key owner
// elsewhere, in the terms settled by #555 (design/encryption/04-opaque-vaults.md §2). In one place so model.test.ts
// can hold it to what the server can do with one: show its read-outs and dump it. Pure (no React).

export const OPAQUE_COPY = {
  title: 'Opaque vaults',
  description:
    'Hosted here as ciphertext only, for a key owner elsewhere. This server holds no usable keys for them: it can show what they take and dump them, nothing else.',
  dumpHint: 'To save one for its key owner, run this on the server:',
  dumpCommandLabel: 'Copy dump command',

  storage: 'Stored',
  objects: 'Objects',
  keyOwner: 'Key owner',
  keyFingerprint: 'Key fingerprint',
  lastGeneration: 'Last generation',
  generationsKept: 'Generations kept',
  vaultUid: 'Vault uid',

  objectCount: (objects: number, staged: number) =>
    staged > 0 ? `${objects} (${staged} not in a manifest generation yet)` : String(objects),
  noGeneration: 'None yet',
  generation: (n: number, when: string) => `${n}, received ${when}`,
  // What this server keeps, and the key owner's number when this server's ceiling is lower.
  retention: (effective: number, owner: number) =>
    effective === owner ? String(effective) : `${effective} (key owner asks for ${owner})`,
  node: (id: string) => `Node ${id}`,
} as const

export const allCopy = (): string[] =>
  Object.values(OPAQUE_COPY).flatMap(v => (typeof v === 'string' ? [v] : []))
