- Add `vh vault opaque list | info | dump` and ws `vault.opaque.list` and `vault.opaque.get` (contract models
  OpaqueVaultReadout, OpaqueVaultKeyOwner, OpaqueVaultGeneration) for super admins (#553).
- Stream an opaque vault's dump to the vh client as a POSIX ustar archive over the CLI transfer frames, instead of
  writing a directory on the daemon host; refuse it to agents and leave it out of the MCP catalog (#553).
- Show hosted opaque vaults' read-outs in the web console's Vaults page for super admins (#553).
- Count opaque vaults and their stored bytes in stats.system.storage (opaque_vault_count, opaque_storage_bytes); the
  dashboard storage card and /health/storage show them only while one is hosted; no system.storage.no_vaults warning
  on a server that hosts only opaque vaults (#553).
