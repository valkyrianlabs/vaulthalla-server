## Vaults

- **Commands and a console section for opaque vaults.** `vh vault opaque list` and `vh vault opaque info <vault>`
  show each opaque vault a server hosts: its display name, storage used, object count, the key owner's node id and key
  fingerprint, and the last manifest generation with when it arrived. `vh vault opaque dump <vault> <file>` streams
  one as ciphertext to the machine `vh` runs on, as a tar archive of every object, every encrypted manifest generation
  and an index (`vault.json`) with their sizes and BLAKE2b-256 hashes; nothing is written on the server, and with the
  key owner's keys the archive restores the vault without it. Super admins only; the dump is refused to agents and
  recorded in the audit trail. The web console shows the same read-outs to super admins in an **Opaque vaults**
  section of **Vaults**, and nowhere else. Nothing places an opaque vault on a server yet: they arrive with a later
  change, so these show none until then.
- The storage health page and the dashboard's storage card count opaque vaults and the bytes they take on this
  server's disk, and a server that hosts only opaque vaults won't warn that it has no vaults.
