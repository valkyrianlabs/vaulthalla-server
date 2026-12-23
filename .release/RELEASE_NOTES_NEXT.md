# A vault in several buckets, and control over what stays on disk

## When you upgrade

- **Take a database dump first** if you may need to go back. This release changes how the database records a vault's bucket,
  and installing an older version doesn't undo that. Nothing changes for vaults with one bucket, and the upgrade contacts no
  bucket.
- **Export the keys of rotated S3 vaults again.** See [below](#export-the-keys-of-rotated-s3-vaults-again).
- **Pin your vaults in your recovery kits again**, with the new `vh-recovery`. Kits you already have keep working.
- **Scripts that rotate keys:** `vh vault keys rotate` only reports, until you add `--yes`, for a vault with several buckets or
  archived files. Other vaults start at once, as before.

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
needs all but one bucket to be taken away first. A bucket that already holds the vault can't be connected to it again.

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

## Free this server's disk of files that are safely in the bucket

An encrypted S3 vault with the sync strategy `cache` no longer has to fit on the server's disk. Nothing changes until you use
one of these:

- `vh fs free <vault> <path>` shows what could be freed, what stays and why. `--yes` does it. A freed file stays in the vault
  and is downloaded again when it is opened.
- `vh fs keep set <vault> <path>` keeps a file or folder on the disk, with everything added to it later. `--off` lets a folder
  inside a kept one go.
- `vh vault update <vault> --local-limit 700G` lets the sync free the files used longest ago while the vault takes more than
  that. `off` is the default.
- `vh fs ls` shows for S3 vaults whether each file is on the disk.

**In the web console** the file browser has **Free server space** and **Keep on server** in the menu of each item and for a
selection. Each first shows what would go or what has to be downloaded, at what price and whether it fits. The work then goes
on in the background, with its progress. The list marks files that are in the buckets only and files that are kept, and a
file's details show what each bucket has of it. The vault's settings have a new part, **Space on this server**, with how much
of the vault is there and the limit. Opening a file that isn't on the server says that it is downloaded first, asks before a
large one, and says why when it can't be: no room on the disk, a cost limit, or an archived file.

**When a copy goes.** Only after every bucket of the vault was asked and proven to have the file's current content, and at
least one can give it back at once. If a bucket is paused, filling, out of reach or was changed by another program, the file
stays. Files whose only other copies are archived stay too, unless you name them with `--archived-ok --confirm <vault>`.

**What opening a freed file means.** The whole file is downloaded before the first byte, and the provider bills it. New Nginx
sites wait up to an hour for that on `/download`. An existing site gives up after a minute, which breaks off share links and
zipped folders with large freed files: add `proxy_read_timeout 3600s;` to its `location /download` block. A backup
program or virus scanner that reads the whole mount downloads everything again.

Vaults with local versioning, vaults that another server mirrors, and vaults whose bucket has the files under their own names
keep everything on the disk.

## Recovery kits and several buckets

A recovery kit now remembers, for each bucket of a vault, which state that bucket had reached. `vh vault recover` compares the
bucket it reads from with that bucket's own entry, so it notices when any of them was put back to an older state.

- **What to do:** pin your vaults in the kit again (`vh vault keys status <vault> --json > status.json`, then
  `vh-recovery kit add-vault kit.json --status status.json`), with the new `vh-recovery`, and after every bucket you add. An
  older `vh-recovery` still reads the kit, but drops the new entries from it when it adds a vault.
- The kit now also names the buckets and their providers' hosts. It has always held the recovery seed: keep it as before.
- `vh vault keys status` shows the position of every bucket.
- A bucket the kit doesn't know is recovered, and the report says "freshness unverified".
- **Kits you already have keep working.** Their position doesn't say which bucket it is of, so a recovery says "freshness
  verified" only when the bucket's history leads back to it. A bucket without object versioning that has moved on since the kit
  was made is now reported as "unverified", where it said "verified" before. If the position contradicts the bucket (`fork`),
  `--accept-rollback` now recovers it, for such kits only.

## Export the keys of rotated S3 vaults again

If you have ever rotated the key of a vault with a bucket (S3, R2 or B2), export its keys once more after this upgrade:
`vh vault keys export <vault>`. An export made after a rotation could lack the older key that parts of the bucket's encrypted
index still use. Recovering the vault from its bucket with such an export could then lose the names of some folders and
files. Nothing in your vaults or buckets is damaged, and vaults that were never rotated aren't affected.

## Fixes

- A Cloudflare R2 bucket can be attached to a vault. The check of what a bucket supports failed on R2, so attaching was
  refused, and it left a small test object under `.vaulthalla/probe/` in the bucket, which you can delete.
- A file whose content is only in the bucket, or a folder with such a file, can be renamed and moved in vaults with opaque
  object names.
- A file edited during a key rotation and not yet uploaded was listed in the bucket's index under the wrong key, so a
  recovery from the bucket couldn't open it.
- `vh vault sync`, `vh vault leave` and `vh vault replica remove` accept a vault name with `--owner`, as their help says.
  They only worked with the vault's ID. `vh pricing budget set-vault` and `disable-vault` can name another user's vault the
  same way.
