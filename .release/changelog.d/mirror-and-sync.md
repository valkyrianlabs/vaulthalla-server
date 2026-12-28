- The sync strategy `sync` is an old name for `mirror`: still accepted, no longer offered or sent. Existing vaults and gateway
  upstream profiles are converted, and nothing else about them changes. Migration 215.
- Shared vaults (`vh vault join`, experimental): `mirror` takes a joined server's changes, what that server deletes stays in the
  trash for at least 24 hours, and the strategy is each server's own. The reason `manifest_mirror_shared` is now
  `manifest_hybrid_shared`.
- Health: `system.storage.server_joined`; ws `SyncBucketStatus.server_joined_at`.
