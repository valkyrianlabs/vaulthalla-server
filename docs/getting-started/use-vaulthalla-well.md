---
title: How To Use Vaulthalla Well
description: Seven things Vaulthalla assumes about how you use it, with one example each. Knowing them spares you most surprises.
order: 25
status: published
tags:
  - overview
  - operator
---

# How To Use Vaulthalla Well

Vaulthalla assumes a few things about how you work with it. They are easy to live with once you know them, and most surprises come from not knowing them. Reading this takes about five minutes.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Work Through Vaulthalla, Not Around It

Add, change and delete files with the web console, Vaulthalla Desktop, `vh`, the mounted folder or the S3 gateway. Then Vaulthalla knows who did it, checks whether they may, and puts what was deleted in the trash.

If a vault's bucket holds readable files, people and programs can also change them there, with the provider's own tools. Vaulthalla accepts such a change and makes it here too. It works, but it's a bit of a tightrope: the history can't say who it was, and the old version stays in the trash for only a day. With smart versioning on, Vaulthalla keeps your version until you decide, as long as there is room.

In an encrypted bucket nobody can edit a file by hand. If an object goes missing or gets damaged there, the server puts its own copy back, if it has one.

:::callout[Example]{variant="info"}
Someone tidies up in the provider's web page and deletes an old folder in the bucket. At the next sync the folder is gone from the vault too, for everybody who used it. You have a day to bring it back, and nobody can look up who did it.
:::

More: [S3 And R2 Vaults](/vaults/s3-r2-vaults), [Sync](/vaults/sync).

## The Latest Change Wins

A file can change on the server and in its bucket before the two have synced. Then the later change wins. Vaulthalla goes by the time alone: it can't know which version you meant.

If you know which side is right, say so in the vault's settings:

- **Only Vaulthalla should write:** choose *This server wins*. What someone changes in the bucket is put back.
- **Another program fills the bucket:** choose *The bucket wins*.
- **You want to look each time:** choose *Ask me*.

:::callout[Example]{variant="info"}
A camera uploads its pictures straight to the bucket. You edit one of them in the vault, and a minute later the camera sends it again. The camera was later, so your edited picture is replaced. If you want the camera to win every time, set the vault to *The bucket wins*, and it's no longer a question of minutes.
:::

## A Permission Is Meant

Whoever has a permission was meant to have it. Vaulthalla doesn't ask a second person, and it doesn't wonder whether you really wanted that. A role counts for the whole vault, unless you make an exception for a folder.

Links work the same way. Whoever has a link that is open to anyone can use it, and can pass it on.

:::callout[Example]{variant="info"}
A colleague should clear out one old folder, so you give them the role `manager`. Now they can delete everything in the vault, and give others access to it. Give them `editor` instead, which can't delete, and allow deleting inside that one folder.
:::

More: [Vault roles and exceptions for a folder](/admin/users-groups-roles#path-overrides), [Sharing](/sharing).

## A Vault Is Not A Backup

A deleted file stays only as long as the trash keeps it: a day, unless you change that, and less if the disk runs low. Snapshots and earlier versions are on the same disk as the files. A bucket is a second copy, but it follows along when you delete something.

A backup is a copy somewhere else that doesn't follow along: of the database, the server's folder and the keys.

:::callout[Example]{variant="info"}
You delete the wrong folder on Friday evening and miss it on Monday. With the trash set to a day, it's gone. If nobody looks at the weekend, let the trash keep files for a week, and have a backup of what you can't lose.
:::

More: [Backup And Recovery](/vaults/backup-and-recovery), [File Recovery](/vaults/recovery).

## Without Your Keys, Nobody Can Open Your Files

Encrypted files are only as safe as their keys, and the keys are on your server, not with us. We have no copy, and there is no back door. If you lose them, nobody can open the files again, and that includes the people who make Vaulthalla.

So back up the keys when you create your first vault, and again whenever a key changes. Vaulthalla shows you when a backup is missing.

:::callout[Example]{variant="info"}
The server's mainboard dies. The disk is fine, and so is the bucket. With your key backup you set up a new server and restore. Without it, you have a disk full of files that stay closed for good.
:::

More: [Secrets And Key Export](/vaults/secrets-and-key-export).

## The Bucket Is Yours, And So Is Its Bill

Your provider charges you for space, for requests and for downloads. Vaulthalla never sees the invoice. It limits the number of requests from the start, but estimates and warnings in money only work once you choose where prices come from and set a limit.

:::callout[Example]{variant="info"}
A film of 40 GB is only in the bucket. Whoever opens it downloads all of it. At 9 cents a GB, that's 3.60 dollars for one evening.
:::

More: [Cost Control](/cost-control).

## Let Warnings Reach You

Some things have a deadline. If many files disappear from a bucket at once, Vaulthalla follows and sounds the alarm, and you may have only a day to bring them back. You see warnings in the console and in Vaulthalla Desktop. By email they only come once you have set it up.

:::callout[Example]{variant="info"}
On Saturday a faulty script empties half a bucket. With email set up, you know the same day and bring the files back. Without it, you may find out on Monday, when the day is over.
:::

More: [Operator Emails](/admin/operator-emails), [Server Health](/admin/health).

## Where To Go From Here

The [setup guide](/getting-started/web-console#setup-guide) goes through the settings behind all this, one question at a time. You can open it again at any time from the Settings page.
