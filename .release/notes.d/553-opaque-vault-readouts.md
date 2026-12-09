## Vaults

- **See and dump the opaque vaults a server hosts.** `vh vault opaque list` and `vh vault opaque info <vault>` show
  each opaque vault's read-outs: its display name, storage used, object count, the key owner's node id and key
  fingerprint, and the last manifest generation with when it arrived. `vh vault opaque dump <vault> <file>` streams the
  whole vault as ciphertext to the machine `vh` runs on, as a tar archive of every object, every encrypted manifest
  generation and an index (`vault.json`) with their sizes and BLAKE2b-256 hashes; nothing is written on the server, and
  with the key owner's keys the archive restores the vault without it. Super admins only; the dump is refused to agents
  and recorded in the audit trail.
- The web console shows the same read-outs to super admins under **Vaults**, in an **Opaque vaults** section, with the
  dump command to run. An opaque vault appears nowhere else in the console.
- The storage health page and the dashboard's storage card now count opaque vaults and the bytes they take on this
  server's disk, and a server that hosts only opaque vaults no longer warns that it has no vaults.
