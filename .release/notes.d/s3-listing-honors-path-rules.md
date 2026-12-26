## S3 gateway

### A bucket lists only what the key may see

**Security fix.** ListObjects, ListObjectsV2 and ListMultipartUploads now leave out every file and folder that a path
override hides from the key's account or from the key itself, by the same rule as the mounted vault. Before, a key that
could list a bucket at all was answered with every key of the vault: the names, sizes and modification times of files it
could not read. Reading them was always refused, and still is.

It affected accounts and gateway keys with path overrides that hide something: a deny override on a folder, or a vault
role that allows nothing with an allow override for one folder. Accounts and keys without path overrides list what they
listed before, at the same speed.

- What is hidden is not there: it is not counted, makes no common prefix, never shortens a page, and is never named by a
  marker or a continuation token.
- For `vault-allowlist` and `global` keys, the key's own role and overrides hide as well as its account's.
- A client that relied on seeing such names sees fewer of them after the upgrade. `rclone sync` and similar tools compare
  what they can list: check with `--dry-run` before you sync *from* a bucket whose key has path overrides.
- If a key's names must not have been readable, treat the names it could list before this release as known to its holder.

### Keys for accounts that reach a vault through an override

`vh s3-gateway creds create --scope vault-allowlist` refused a vault ("the principal cannot access vault") when the
account's only access to it was an allow override. Such a key can now be made; the account's own rights stay its ceiling.
