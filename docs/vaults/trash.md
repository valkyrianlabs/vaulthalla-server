---
title: The Trash
navTitle: Trash
description: Deleted and replaced files stay in their vault's trash for a time and can be brought back - how long, what a full disk changes, what buckets charge, and how to turn it off.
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
kept on this server and in every bucket of the vault, encrypted as before, and you can bring it back.

::docs-table[Common trash tasks]{kind="generic"}
| I want to | Web console | CLI |
| --- | --- | --- |
| See what can be brought back, and how long | Files > the trash button | `vh trash list <vault>` |
| Bring a file back | Restore | `vh trash restore <vault> <id>` |
| Delete a file for good now | Delete for good | `vh trash empty <vault> <id>` |
| Keep files longer in one vault | Vault > Settings > Trash | `vh trash keep <vault> 7d` |
| Keep files longer in every vault | Settings > Trash | `trash.keep_hours` in `config.yaml` |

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
  turn. This needs the permission to overwrite the file.
- **Restore it beside** the file, as `name (restored).ext`.

## Uploading Over A File

When you upload a file to the web console and its name is taken, you are asked once for all files:

- **Replace** puts the new content into the file that is here. The old content goes into the trash.
- **Keep both** uploads the new one as `name (2).ext`.
- **Cancel** uploads nothing.

The question says what is known: that a file has the same content as the one here, so there is nothing to upload; that it is
the content of an earlier version or of something in the trash, and from when; or that your file was changed before the one
that is here. That last one is only a warning, and it needs the modification date of both files. Files uploaded by older
versions, by the mounted drive or through the S3 gateway have none.

Replacing needs the **Overwrite** permission. A visitor with a share link can't replace a file.

## How Long Files Stay

`trash.keep_hours` in `config.yaml` sets it for every vault, `24` by default. A vault can have a time of its own, from
an hour to a year. The time runs from the deletion, and ends with the first sync after it.

::docs-table[Limits by vault]{kind="generic"}
| Vault | Shortest time |
| --- | --- |
| S3 vaults with the strategy `cache` or `sync` | 1 hour. Sync itself can replace or remove files there, so the trash can't be turned off. |
| Local vaults, and S3 vaults with the strategy `mirror` | None: it can be turned off. A deleted file is then gone with the next sync, and nothing but a snapshot, an earlier version or a backup brings it back. |

Shortening the time asks first, because files that have waited longer than the new time go with the next sync.

Files in the trash use space: here, where they count toward the vault's quota, and in the bucket, which bills them as
before.

## When The Disk Is Nearly Full

Vaulthalla makes room from the trash when a write would not fit otherwise, or when less than 5 % of the disk (at most
10 GiB) is free:

1. First it removes copies from this disk that a bucket provably holds too. Those files can still be restored.
2. Then the oldest files leave the trash early. Files in their first hour always stay.

If that would not be enough, nothing is removed. An upload is then refused because the disk is full, and sync waits and
says why. Nothing is destroyed to make room.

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

Earlier versions emptied the trash with every sync. After the upgrade, files that were still waiting get the full time
from the moment of the upgrade.
