## A vault in more than one bucket

An encrypted vault that has a bucket can now keep a full copy of its files in further ones, for example Backblaze B2 beside
AWS. The buckets are equal: every file goes to each, and any one alone is enough to recover the vault.

- `vh vault remote add <vault> --api-key <key> --bucket <bucket>` shows what would be sent and what it costs, and changes
  nothing. With `--yes` the vault's sync fills the bucket in the background while the vault stays in use.
- `vh vault remote list <vault>` shows every bucket and what each still lacks.
- `vh vault remote set <vault> <remote>` pauses or resumes a bucket, and sets its storage tier or which is read first.
- A file archived in AWS stays readable from B2, without a restore.

**What it costs.** Files on this server's disk are uploaded once more. Files that aren't are first downloaded from the
bucket that has them, which its provider bills as egress, and archived files must be restored before they can be copied.
The second provider bills its own storage every month. Adding the bucket while the files are still on disk is the cheapest.
Backblaze also keeps deleted files, hidden and billed, until a lifecycle rule for the prefix `o/` removes them; the command
says which one to set.

**What such a vault can't do yet:** rotate its encryption key, give up one of its buckets, or be detached. Event-driven
sync, replicas, read grants, provider versioning and managed storage don't work with several buckets either. The web
console shows only the first bucket.
