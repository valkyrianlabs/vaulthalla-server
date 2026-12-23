## A vault's buckets in the web console

**Vault › Settings** now shows every bucket of a vault: its state, what it still lacks, storage tier, access, last sync and
what went wrong. With one bucket it reads as before.

- **Add a bucket…** lets you pick a credential and an empty bucket, then shows what would be sent, downloaded and billed.
  Nothing is sent until you confirm.
- **Pause**, **Resume**, **Sync now** and **Settings** (storage tier, which bucket is read first) act on one bucket.
- **Remove…** shows what only that bucket has and what to do about it, and asks for the vault's name.
- The vault list, the vault's header, the overview and **Sync & cost** show all buckets too. A budget check under
  **Cost control** asks which bucket it is for.

A bucket's access, its files' tiers by folder and rotating a vault's key stay on the command line.
