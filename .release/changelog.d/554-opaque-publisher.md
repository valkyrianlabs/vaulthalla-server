- Add the opaque publisher (#554): one opaque manifest chain per vault (vl-vaultfmt's publish protocol over the core's
  database, migration 187), collected from the vault's own files (Manifest::collect local_files: no version or
  snapshot history), and delivery to each accepted opaque copy over the object lane, objects before the root that
  names them, intermediate generations in order for a copy that is behind.
- Add peer.opaque.objects, .generations, .delete and .retention to the opaque wire allowlist and the host's handlers
  (owner from the authenticated peer row, key fingerprint checked against its pinned keys).
- Add vh mirror opaque sync and ws mirror.opaque.sync; mirror.opaque.* rows carry a publish status (model
  OpaqueCopyPublish).
- Refuse opaque copy offers and publishing for S3 vaults with the cache sync strategy (opaque_bucket_only_files).
