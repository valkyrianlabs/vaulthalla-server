## A vault in more than one bucket

An encrypted vault that has a bucket can now keep a full copy of its files in further ones, for example Backblaze B2 beside
AWS. The buckets are equal: every file goes to each, and any one alone is enough to recover the vault.

- `vh vault remote add <vault> --api-key <key> --bucket <bucket>` shows what would be sent and what it costs, and changes
  nothing. With `--yes` the vault's sync fills the bucket in the background while the vault stays in use.
- `vh vault remote list <vault>` shows every bucket and what each still lacks.
- `vh vault remote set <vault> <remote>` pauses or resumes a bucket, and sets its storage tier or which is read first.
- `vh vault remote remove <vault> <remote>` shows what taking a bucket away would mean, and with `--confirm <vault>` does it.
  The bucket is left as it is, with everything in it. It is refused while anything has its only copy there;
  `--fetch-first` downloads such files to the server first.
- `vh vault keys rotate <vault>` shows for such a vault what each bucket would be sent and what that costs, and starts with
  `--yes`. Files that aren't on the server are downloaded to its disk one at a time. The old key is kept until no bucket needs
  it any more, also when one is paused.
- A file archived in AWS stays readable from B2, without a restore.
- `vh vault recover` works from any one of the buckets, and says when the state it brings back was published.

**What it costs.** Files on this server's disk are uploaded once more. Files that aren't are first downloaded from the
bucket that has them, which its provider bills as egress, and archived files must be restored before they can be copied.
The second provider bills its own storage every month. Adding the bucket while the files are still on disk is the cheapest.
Backblaze also keeps deleted files, hidden and billed, until a lifecycle rule for the prefix `o/` removes them; the command
says which one to set.

**What such a vault can't do yet:** event-driven sync, replicas, read grants, provider versioning, managed storage and key
salvage don't work with several buckets. Detaching a vault, or deleting it together with its bucket,
needs all but one bucket to be taken away first. A recovery kit knows the position of the first bucket's index only: to
recover from another bucket, use a key export. A bucket that already holds the vault can't be connected to it again. The
web console shows only the first bucket.
