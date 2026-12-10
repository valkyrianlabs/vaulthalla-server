## Opaque copies

- **A linked server can now hold one of your vaults as an opaque copy: ciphertext only, with no usable keys.** The
  server that owns the vault's keys publishes its encrypted files and manifest to the other server a few seconds after
  every change. The holding server can store, report on, dump and remove the copy, but can't read file or folder names,
  paths or contents, and no user names cross the link. It sees what an encrypted bucket shows (the display name, sizes,
  object counts, when files change, key rotations, the key owner's node id and key fingerprint) and holds the vault's
  recovery envelopes, which only your recovery kit opens. [Opaque Copies](https://vaulthalla.io/docs/server/mirroring/opaque-copies)
  has the full list and when to choose a copy instead of a mirror.
- On the holding server the copy is an **opaque vault**: every other feature refuses it with the code `opaque_vault`
  (exit code 77 in the CLI, HTTP 403). `vh vault opaque list` and `vh vault opaque info <vault>` show its read-outs, as
  does the **Opaque vaults** section of **Vaults** in the web console.
- **A copy can't be forged or silently rolled back.** Every byte is checked against its size and hash, and the server
  that owns the keys checks the copy's generations whenever the link comes up and before each publish or recovery. A
  copy that serves an older state (`host_chain_rolled_back`) or another chain (`host_chain_diverged`) stops publishing:
  end it with `--remove-copy` and offer the vault again.
- **A copy is not a backup.** It holds the current files and a few manifest generations (`--retention` per offer,
  otherwise `vaults.opaque.retained_generations`, default 5, capped by the holder's
  `vaults.opaque.max_retained_generations`), and no version or snapshot history.
