## Audit trail

- **Every changed setting leaves an event.** Only sharing, network discovery, pricing, device connections and the S3 gateway did, besides
  the sign-in policy, email and the trash. Now a change to sync, the cache, services, vaults, the database or any other section is in the audit
  trail, in `vh health events` and marked on Health's trends, in the same words:
  `cooper changed sync.worker_threads from 0 to 8 (works after a restart)`. The event also says whether the console, `vh` or
  Vaulthalla Desktop made the change.
- **A new API key or access key for email is recorded**, named without its value. So are refused changes, which name the setting
  and not what it was to become.
- Changes to the sign-in policy say which setting changed, where they only named the policy before. Token lifetimes are told
  with their values: they were taken for secrets by their names.
