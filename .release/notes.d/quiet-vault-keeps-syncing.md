## Sync

### Encrypted vaults keep syncing after a quiet day

- **An encrypted S3 or R2 vault no longer stops after a day without uploads.** If nothing was uploaded for more than 24 hours
  (`max_remote_index_age`), because nobody added anything or the server was off, its next sync stopped with "remote index is
  stale". From then on nothing written there reached the bucket until someone ran `vh vault sync reconcile`. The files stayed on
  the server the whole time; only their copy in the bucket was missing. Releases up to 1.43.0 are affected.
- **Vaults that stopped this way go on by themselves after the upgrade** and upload what is missing. Nothing needs to be done.

Vaults with event-driven sync and vaults whose files have readable names in the bucket were not affected.
