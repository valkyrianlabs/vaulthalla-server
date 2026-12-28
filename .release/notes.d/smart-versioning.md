## Sync

### Files changed in the bucket, not through Vaulthalla

When somebody changes or deletes files directly in a vault's bucket, the vault follows, and now keeps the versions you had until you
decide. The Sync page of the web console and Desktop lists them as "Changed outside Vaulthalla", with **Keep the change** and
**Bring mine back**. `vh vault sync outside` does the same.

- This applies to vaults with the conflict setting `auto` that keep no versions of their own.
- All vaults together use up to 25 GB for it (`vaults.smart_versioning.limit_gb`), and never reserve it: the versions go as soon as
  the room is needed. A larger change stays for 24 hours, and the server warns you at once, at half time and an hour before.
- When a file changed on both sides and yours was the later one, the bucket's version is fetched before it is replaced. That can
  cause a small download.
