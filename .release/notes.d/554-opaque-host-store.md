## Vaults

- **Opaque vaults keep only the last few manifest generations.** The key owner says how many encrypted manifest
  generations a hosting server should keep; the server keeps the smaller of that number and its own ceiling,
  `vaults.opaque.max_retained_generations` in `config.yaml` (default 5, 1 to 1000), and drops older generations as new
  ones arrive. The vault's objects are never dropped this way, and a dump still restores the vault. `vh vault opaque
  info` and the console's **Opaque vaults** section show both numbers. A hosting server also accepts whatever
  generation number the key owner is at when it first receives one, so one numbering serves every server that holds a
  copy. Nothing places an opaque vault on a server yet: these apply once a later change does.
