- Add the opaque vault kind (migration 184): vault.type 'opaque' with opaque_vault (key owner node id and key
  fingerprint, manifest head), opaque_manifest_generation and opaque_object; no vault_keys row, no file tree (#553).
- Store opaque objects and encrypted manifest generations in the vault's backing directory, checked by size and
  BLAKE2b-256; accept a generation only when it follows the head, refusing replay, conflict and gaps; delete objects
  only on the key owner's instruction; read-outs and a self-describing ciphertext dump (#553).
- Refuse an opaque vault everywhere else with one typed refusal, code opaque_vault: vault loading and listings, storage
  engines, RBAC, ws, CLI (exit 77), HTTP (403), FUSE (EPERM), managed storage and mirror-every-vault candidates; a
  database backstop refuses keys, entries, trash, sync, upstream, S3 gateway buckets and shares for one (#553).
