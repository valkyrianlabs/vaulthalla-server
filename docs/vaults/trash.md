---
title: The Trash
navTitle: Trash
description: Deleted and replaced files stay in their vault's trash for a time and can be brought back - how long, how much of the disk it may take, what buckets charge, and how to turn it off.
order: 256
status: published
tags:
  - vaults
  - recovery
  - trash
  - s3
---

# The Trash

A deleted file waits in its vault's trash before it is gone for good, 24 hours unless you change it. Until then it is
kept on this server and in every bucket of the vault, encrypted as before, and you can bring it back. The trash never takes
more than a set part of the disk, and gives way when the disk is low.

::docs-table[Common trash tasks]{kind="generic"}
| I want to | Web console | CLI |
| --- | --- | --- |
| See what can be brought back, and how long | Files > the trash button | `vh trash list <vault>` |
| Bring a file back | Restore | `vh trash restore <vault> <id>` |
| Delete a file for good now | Delete for good | `vh trash empty <vault> <id>` |
| Keep files longer in one vault | Vault > Settings > Trash | `vh trash keep <vault> 7d` |
| Keep files longer in every vault | Settings > Trash | `vh trash server --keep 7d` |
| See how much of the disk it takes | Health > Storage | `vh trash server` |

:::toc[On this page]{depth="2" theme="compact"}
:::

## What Goes Into It

- Files you delete in the console, with `vh`, in Vaulthalla Desktop, in Finder or through the mounted drive, and files
  deleted through the S3 gateway.
- Files that another file replaces when it is renamed over them, as most editors do when they save.
- What a file held before something replaced its content: an upload over it, a save through the mounted drive, a write
  through the S3 gateway, `vh fs put --overwrite`, or sync bringing a newer one from a bucket. In a vault with
  [local versioning](/vaults/recovery) the old content becomes an earlier version instead.
- Files that sync takes away here because they are gone from the bucket.

Folders and links are not kept: restoring a file makes its folders again.

A program that saves the same file every few seconds does not fill the trash. Of what programs replace or delete
through the mounted drive and the S3 gateway, one file an hour and the newest stay. What a person deletes in
the console, `vh` or Desktop is always kept.

The trash is not a backup, and not a history of versions. For those see [File Recovery](/vaults/recovery) and
[Backup And Recovery](/vaults/backup-and-recovery).

## Restoring

A file comes back where it was, with its dates, and nothing is uploaded again. If another file
has the name by now, the restored one comes back beside it as `name (restored).ext`. Nothing is ever replaced.

You need the permission to write at the old path. The listing leaves out files you could not see before.

When the content is no longer on this server, the listing says what a restore takes:

- **In a bucket:** it is downloaded, at the price shown. In a vault with the strategy `cache` it stays in the bucket
  until somebody opens it.
- **Archived** (Glacier Flexible Retrieval, Deep Archive): the file is back at once, but its content has to be
  restored in the bucket before it opens. That takes hours and is billed. See
  [Storage tiers](/vaults/s3-r2-vaults#storage-tiers).

### Earlier Content Of A File

When the content of a file was replaced, the trash shows the old one as "old content" with the same time left. You can:

- **Put it back** into the file (`vh trash restore <vault> <id> --in-place`). What the file holds now goes into the trash in
  turn. This needs the permission to overwrite the file. When the trash can't take what the file holds now, because it is too
  large, nothing is changed and you are told so.
- **Restore it beside** the file, as `name (restored).ext`.

## Uploading Over A File

When you upload a file to the web console or Vaulthalla Desktop and its name is taken, you are asked once for all files:

- **Replace** puts the new content into the file that is here. The old content goes into the trash. When it is too large for the trash, or the
  server is low on disk space, the window says so first.
- **Keep both** uploads the new one as `name (2).ext`.
- **Cancel** uploads nothing.

The question says what is known: that a file has the same content as the one here, so there is nothing to upload; that it is
the content of an earlier version or of something in the trash, and from when; or that your file was changed before the one
that is here. That last one is only a warning, and it needs the modification date of both files. Files uploaded by older
versions, by the mounted drive or through the S3 gateway have none.

Two smaller choices are in the same window:

- **Replace and don't ask me again** is remembered for your account, in every browser and in Desktop. From then on the upload
  replaces at once, and its line in the list of transfers says what it replaced. Where the trash can't keep the old
  content, the window comes once more and says that it is gone for good. **Replace and don't ask me again in this vault** ends that, too. **Your account > Uploads** lists these vaults, with **Ask again** for each. To be asked again everywhere, use the switch there, or **More > Ask Before an Upload Replaces a File** in Desktop.
- **Keep earlier versions in this vault** switches [local versioning](/vaults/recovery) on, if you may change the vault.

A vault with local versioning doesn't ask: the old content stays as an earlier version. Versions keep what is on this
server's disk, though. When the content of a file is only in the bucket, as in a vault with the strategy `cache`, the old content
goes into the trash, and you are asked.

Replacing needs the **Overwrite** permission. A visitor with a share link can't replace a file.

Files that were changed in a bucket without Vaulthalla can wait here for a decision instead of a time. They are marked, and
emptying the trash leaves them out. See [Smart Versioning](/vaults/sync#smart-versioning).

## How Long Files Stay

`trash.keep` in `config.yaml` sets it for every vault: `24h` by default, or for example `2h`, `90m`, `7d` or `off`. A vault
can have a time of its own. One that has none follows the server's setting, also when you change it later. The time runs
from the deletion, and ends with the first sync after it.

The trash of a vault without a bucket can be turned off. What you delete is then gone at once, and nothing but a snapshot, an
earlier version or a backup brings it back. A vault with a bucket always has a trash, of an hour or more.

**What sync removes or replaces here because of the bucket stays for at least 24 hours**, also with a shorter time. Nobody was asked about it, so there is a day to notice a mistake. It doesn't count towards the trash's size limit, and only
a nearly full disk ends it early, after everything else in the trash is gone. See
[When The Bucket Changes](/vaults/sync#when-the-bucket-changes).

A change counts for files that are in the trash already. A shorter time asks first and says how many files, and how much
data, go with the next sync.

## How Much Space It Takes

The trash of all vaults together takes at most 5 % of this server's disk. `trash.max_size` changes that, as a share of the
disk (`5%`) or a size (`200GB`), and one vault can have a lower limit of its own (`vh trash keep <vault> --max-size 20GB`).
When it is full, the oldest files go first, whatever time they have left.

A file larger than the limit is not kept. The console, `vh` and Desktop say so before you delete it: this can't be undone.
If a bucket of the vault holds the file, it waits there instead. A file whose content an
[earlier version or a snapshot](/vaults/recovery) keeps takes no room in the trash and has no limit.

You see the trash as a figure of its own in Health > Storage, on each vault's page and with `vh trash server`, with a
button to empty it. It is never counted as a part of your files. What waits in a bucket is shown too, because your provider
bills it as before. It has no size limit there and goes when its time is over. Files in the trash of a vault with a quota
count toward that quota. The trash of a deleted vault that can still be restored counts toward the server's limit.

## When The Disk Is Low

While less than 10 % of the disk is free (`trash.low_space`), the trash is emptied early, although its files are within
their time and the trash within its size:

1. First, copies that are somewhere else too: a bucket provably holds the content, or the server in charge of a
   [mirrored](/mirroring) vault does. Those files can still be restored.
2. Then the oldest files, until enough is free again or the trash is empty.

The question before a delete says when that is so, because the file may not stay in the trash for its whole time.

You are warned, for example: "This server is low on disk space: 38 GB free. 12 GB of trash was emptied early." The warning is
the [health finding](/admin/health) `system.storage.low_disk`. It shows up in the console, in Vaulthalla Desktop's notifications,
in `vh status` and `vh trash server`, also when nothing is left in the trash. It goes by itself once enough is free, at the
latest a day after the last file went early.

When even less is free, 5 GB on most servers (`disk.keep_free`), the server takes no new files: uploads are refused with the
reason, and downloads from buckets and copies of linked servers' vaults wait. A program that saves over a file on the mounted
drive gets an error, also when the disk gets too full in the middle of the save, and the file stays as it was. Reading and
deleting go on, and deleting for good or emptying the trash makes room at once.

## What Sync Takes Away

Nobody is asked before sync replaces or removes a file, so what it took away stays for at least 24 hours in every vault with a
bucket. The size limit doesn't count it meanwhile, and only a nearly full disk ends it sooner. When there is no room for more,
sync waits and its status says why. It goes on by itself once there is room again.

Files you delete yourself can go earlier.

## Buckets

- A file that leaves the trash is deleted from every bucket of the vault. A paused or unreachable bucket catches up
  later.
- Where the bucket holds files under their own names (`path_v0`), another file with the same name takes the place of
  the trashed one there. Its content stays on this server; if only the bucket had it, it is downloaded first.
- Archive tiers bill a minimum time for each object, up to 180 days. Deleting earlier does not save it, and the
  question before `vh trash empty` says so.

## Mirrored Vaults

For a vault that is [mirrored](/mirroring) between two servers, the server in charge decides when a file leaves the
trash. The other one keeps its copy as long, and shows the trash without offering to change it.

## Upgrades

Earlier versions emptied the trash with every sync, so nothing could be restored.

- Files of S3 vaults that were still waiting at the upgrade get the full time from that moment, as long as a bucket has
  them. The bucket is asked before a file is called gone.
- Vaults without a bucket kept the records of deleted files, but not the files. Those records are closed with the upgrade
  and no longer counted as trash.
- `auditing.files_trashed.retention_days` stays in `config.yaml` and only says how long the *record* of a file is kept that
  has left the trash. It never was a waiting time, and isn't read as one.
