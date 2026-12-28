---
title: Serve A Media Library From A Vault
navTitle: Media Library (Jellyfin, Plex)
description: Use a vault as the library of Jellyfin or another media server, on the same Linux host or on another machine - how the mount streams films without copying them, the read-only service account, keeping the library on the server's disk, what a freed or archived film means, the Jellyfin and Plex settings worth changing, and a read-only rclone mount over the S3 gateway for a media server elsewhere.
order: 207
status: published
tags:
  - vaults
  - fuse
  - media
  - jellyfin
  - plex
  - rclone
  - s3-gateway
---

# Serve A Media Library From A Vault

A media server on the same Linux host can use a vault as its library: point it at `/mnt/vaulthalla/<vault>` (the folder carries the vault's FUSE name, which `vh vault info <vault>` shows) and the films exist once, encrypted on disk and, for an S3 vault, archived in its bucket. This page uses Jellyfin as the example and has the settings for Plex as well; both were run against the mount. Everything in it holds for any program that only reads files, such as Emby, Kodi, `mpv` or `ffmpeg`.

A media server on **another machine** reads the same vault over the S3 gateway, through a read-only `rclone` mount; see [A Media Server On Another Machine](#a-media-server-on-another-machine). The vault's files and keys then stay on the Vaulthalla server alone.

:::toc[On this page]{depth="2" theme="compact"}
:::

## How The Mount Serves A Film

Opening a file to read it copies nothing. The mount reads the encrypted file in place, in chunks of 64 KiB, and each chunk is authenticated before any byte of it is handed out. So:

- the first byte comes at once, whatever the file's size, and a seek anywhere costs the same as a read;
- a file whose index is at its end, as in many MP4 files straight from a camera or a capture device, opens as fast as any other: the jump to the end is one more read;
- a library scan reads only what the scanner asks for, typically a few megabytes at the start and end of each film;
- nothing is written to the server's disk for a reader, and what it reads is not kept in the kernel's cache;
- an open film costs the server about 130 KiB of memory, whatever the film's size: the mount reads nothing ahead and caches nothing, so there is no cache to size;
- every read is checked against the reader's permissions, so taking a role away ends playback at the next read.

Opening a file to **write** it is different: the mount decrypts the whole file into a private working copy first, as it always did. Programs that only read never pay for that. A file that is still in the format older versions stored (see [Content Format And Conversion](/vaults/encryption#content-format-and-conversion)) also gets a working copy when read, because it can only be verified whole. The server converts such files in the background, except in an S3 vault that still needs `vh vault migrate-layout`; `vh vault format status all` shows what is left and why.

::docs-table[Measured on a 50 GB film]{kind="generic"}
| What | Before streaming | With streaming |
| --- | --- | --- |
| `ffprobe` of a 51.5 GB MKV | 4 min 47 s | 0.4 s |
| Time to the first byte | 6 min 17 s | 1 ms |
| Decrypted to answer `ffprobe` | 51.5 GB (the whole file) | 2.7 MB |
| Space used on the server's disk meanwhile | 51.5 GB | none |
| Seek to the middle or the end, then read 1 MiB | 60 to 70 ms, after the wait above | 2 to 5 ms (up to 30 ms on a busy machine) |
| Sequential read | 150 MiB/s, after the wait above | 270 to 570 MiB/s |
| Four films at 120 Mbit/s each, jumping every 5 s | each starts after 6 min 36 s | all four at full rate from the first second |

The numbers are from a test machine with generated media (HEVC 1440x1080 at 80 Mbit/s with FLAC in MKV). With the server held to four CPU cores, the four films together took about a sixth of one core, and the server used under 140 MiB of memory.

A whole library costs a scan little. Jellyfin 12.4 scanned 70 film folders (54 GB, each film with an `.nfo`, a poster and a fanart file beside it) in under a minute and read 1 GB of them to do so; 47 MP4 recordings took 8 seconds. A later scan with nothing changed read 12 MB.

## Give The Media Server Its Own Account

The mount identifies a process by its Linux user and checks that user's Vaulthalla roles on every operation. Create an account for the media server's Linux user and give it a role that can only read:

```bash
vh user create jellyfin --role unprivileged --linux-uid "$(id -u jellyfin)"
vh vault role assign films reader --user jellyfin --owner <owner>
```

`<owner>` is the user the vault `films` belongs to. Every command on this page takes a vault's id in place of its name (`vh vault list` shows it), and then needs no `--owner`.

`unprivileged` gives the account no administrative rights, and `reader` is read-only in that vault: it lists, opens and reads, and cannot add, change, rename or delete anything. `vh user create` also prints a password for the web console, once, and gives the account a local vault of its own; a media server needs neither. Check the account as its Linux user:

```bash
sudo -u jellyfin ls /mnt/vaulthalla/films
sudo -u jellyfin head -c 1 /mnt/vaulthalla/films/some-film.mkv | wc -c    # 1
sudo -u jellyfin touch /mnt/vaulthalla/films/test                          # Permission denied
```

A read-only account is the point: a media server that cannot write cannot delete a film, rename one, or leave its own files between yours, whatever its settings say. To hide part of a vault from it, add a permission override for that path; see [Users, Groups And Roles](/admin/users-groups-roles).

Run the media server only while the mount is there. Without the mount, `/mnt/vaulthalla` is an empty folder, and a scan of an empty folder can make the media server forget the library. For Jellyfin's systemd unit:

```bash
sudo systemctl edit jellyfin
```

```ini
[Unit]
After=vaulthalla.service
BindsTo=vaulthalla.service

[Service]
ExecStartPre=/bin/sh -c 'grep -q " /mnt/vaulthalla .* - fuse.vaulthalla-fuse " /proc/self/mountinfo'
Restart=on-failure
RestartSec=10
```

```bash
sudo systemctl add-wants vaulthalla.service jellyfin.service
```

`BindsTo` stops Jellyfin whenever Vaulthalla stops, whether for an upgrade of the package or after a failure, and the `add-wants` line starts it again when Vaulthalla starts. Without that line Jellyfin stays stopped after every upgrade. `ExecStartPre` makes the start wait for the mount itself: it reads the kernel's mount table and never enters the mount, so it cannot hang.

## Keep The Library On The Server's Disk

In a **local vault** every file is on the server's disk, always. There is nothing to set.

In a **hybrid vault**, store the library on disk, as new vaults do with everything (`vh fs store films`): nothing of it ever leaves this server. Do not store a library that a media server scans in the cloud.

In an **S3 vault** with the sync strategy `cache`, a file you store through this server stays on its disk until you free it or a limit for the server's disk does. A vault connected to a bucket that already held files starts with those files in the bucket only. Keep the library, so that all of it is here and stays here:

```bash
vh fs keep set films / --owner <owner>     # keeps everything; names what is not on this disk yet
vh fs keep show films / --owner <owner>    # what is kept, and whether all of it is here
vh fs ls films / --owner <owner>           # the ON DISK column: yes, kept or no
```

When some files are not on the disk yet, `keep set` changes nothing and says what a download would take; add `--yes` to keep them and download them. Archived files are named, never downloaded.

A film that is being read is never freed either; that it is open counts.

`vh fs keep` needs the permission to edit the vault (see [vh fs](/cli/fs)); the media server's account never has it.

The server's own upload of a film to the bucket reads the same encrypted file a player reads, and neither waits for the other. While the bucket cannot be reached, films that are on the disk play as usual.

### What A Freed Film Means

A freed film is still in the vault and still listed with its name and size, so a scan sees it. Only its content is no longer on this disk:

- **In a storage class that can be read at once** (Standard, Infrequent Access, R2): opening it downloads the whole file from the bucket first, within the vault's [request and cost limits](/cost-control), keeps it on the disk and then streams it. The download is billed by the provider. A library scan opens every film it has not seen yet, so a scan of freed films downloads them, one after another, until a limit refuses. A download that is refused, by a limit or for lack of room on the disk, or that fails, reaches the player as `Input/output error`; the server's log says which.
- **In an archive class** (Glacier Flexible Retrieval, Glacier Deep Archive): it cannot be opened. The open fails with `No data available`, the media server shows the film as unplayable, and nothing is restored. Restore it deliberately with `vh fs restore films <path> --owner <owner>`, which shows the wait and what the provider bills for, and requests nothing until you add `--yes`.

So for a library that is archived in Glacier Deep Archive, keep it (`vh fs keep set`). The disk limit never frees a file whose only other copy is archived. `vh fs free` does so only with `--archived-ok --yes --confirm <vault>`; do not use it on a library a media server scans.

:::callout[A scan never starts a restore, but it can start downloads]{variant="warning"}
Nothing a reader does through the mount ever asks a provider to restore an archived object. A reader can cause ordinary downloads, of files that were freed and are in a class that is read at once. Keeping the library on the disk rules those out as well.
:::

## What A Reader Sees When A Film Changes

A reader holds the version of the file it opened.

::docs-table[A film changes while it plays]{kind="generic"}
| What happens | What the open reader sees |
| --- | --- |
| The film is replaced by an upload (web console, `vh fs put --overwrite`, S3 gateway, Desktop), restored to an earlier version, or changed by a sync from a bucket or another server | The version it opened, to its end. Whoever opens the film afterwards gets the new one, and the size the film is listed with is the new one's. |
| The vault's key is rotated | The same film, without interruption. The rotation doesn't wait for readers. |
| The film is renamed or moved | Nothing: it plays on. |
| The film is deleted on this server, or a program on the server renames another file over it through the mount | Playback ends: the next read fails (`Invalid argument`). A deleted film comes back only if the vault keeps earlier versions; see [recovery](/vaults/recovery). |
| The film is deleted elsewhere and the delete arrives by sync, from a bucket or a linked server | Nothing yet: the delete waits until nobody on this server has the film open. |
| The reader's role is taken away | Playback ends: the next read fails (`No such file or directory`), and so does opening anything else in the vault. |
| A program on the server opens the film for **writing** through the mount | From the moment its open returns, every reader of that version reads what the writer sees, as on any filesystem, also after a truncation. A reader that still holds an older version, because the film was replaced after it opened, stays on that one. |
| The film is damaged on disk | The read that meets the damaged chunk fails with `Input/output error`, and so does every later read through that open file and every new open of that version while the server runs. No unverified byte is ever returned. The server's log records the first failed read of each open file (`chunk_auth_failed`, with the entry's number). Store the film again from another copy; the server does not replace a damaged file from the bucket on its own. |

A film that someone has open for writing, or whose last save could not be completed, is read from its working copy by everyone, exactly as before.

## Jellyfin Settings Worth Changing

These are the settings that matter for a library on the mount, under the names Jellyfin 12.4 shows them. Other media servers have the same switches under other names.

- **Folders** (of the library): `/mnt/vaulthalla/<vault>` or a folder in it. If Jellyfin runs in a container, bind-mount that path read-only and map the Vaulthalla account to the uid the container's process has **on the host**: the mount checks the uid that actually reads. Run the process as a user other than root inside the container; in a rootless container its host uid then comes from the user's `/etc/subuid` range. Root on the host (uid 0) cannot be mapped to an account. A container keeps the mount it was started with, so restart it whenever Vaulthalla restarts; the unit settings above do that for a container that runs as a systemd unit.
- **Enable real time monitoring: off.** The kernel only reports what local programs do through the mount. A film added from the web console, another device or a sync is not announced under its name, so rely on the scheduled library scan, or start one after an upload.
- **Save artwork into media folders: off**, **Metadata savers: none**, **Save trickplay images next to media: off.** The account is read-only, so each attempt would fail and be logged. Jellyfin then keeps all of it in its own data directory, which should stay on a normal disk outside the vault.
- **Extract chapter images during the library scan: off**, **Extract trickplay images during the library scan: off.** Each reads its film from start to end once. That costs CPU for decrypting and decoding and nothing on disk; leave it to the nightly scheduled tasks so a scan stays short.
- **Allow media deletion from** (per user): no library. The role refuses a deletion anyway; the setting spares users the error.
- **Transcode path**, **Cache path** and **Metadata path**: outside the vault, as by default.

Playback and scans need no special settings: direct play, remuxing and transcoding all read the file like any other.

## Plex Settings Worth Changing

Plex Media Server reads a library on the mount the same way. Give its Linux user (`plex`) the read-only account and bind `plexmediaserver.service` to Vaulthalla as shown for Jellyfin. The settings, under the names Plex Media Server 1.43 shows them:

- **Empty trash automatically after every scan: off** (Library; on by default). A film that a scan could not find, because the mount was away, is then only marked unavailable and comes back with the next scan, instead of being dropped from the library with what Plex knew of it.
- **Scan my library automatically: off**, **Run a partial scan when changes are detected: off** (Library; both off by default). They rely on the kernel announcing changes, which it does only for what local programs do through the mount. Use **Scan my library periodically**, or start a scan after an upload.
- **Allow media deletion: off** (Library; on by default). The role refuses a deletion anyway.
- **Generate video preview thumbnails**, **Analyze audio tracks for loudness** (Library) and **Perform extensive media analysis during maintenance** (Scheduled Tasks): each reads through every film once. That costs CPU for decrypting and decoding and nothing on disk; turn them off, or leave them to the scheduled maintenance.
- Keep Plex's data directory, with its database, on a normal disk outside the vault, as it is by default.

For films of your own, a library of the type **Other Videos** (agent **Plex Personal Media**) looks nothing up online. In a container, the account belongs to the uid the Plex process has on the host, not to the root user the container starts as.

## A Media Server On Another Machine

When the media server runs somewhere else, a second VM for instance that also runs programs you don't want near the vault, give that machine a read-only view instead of the vault: it mounts the vault with `rclone mount` over the [S3 gateway](/s3-gateway), with a key that can only read the vaults you select. Nothing of the vault is stored on that machine, and the key can't change or delete a film.

This needs a Vaulthalla newer than 1.42.0. Older servers built every answer in memory, and what rclone asks for by default, the rest of the film, can exhaust it.

The gateway sends a film as it reads it, 256 KiB at a time, whatever the film's size, and stops reading the moment the client closes the connection, which `rclone` does at every seek. A film in the current content format is authenticated chunk by chunk as it is sent, as on the mount.

### On The Vaulthalla Server

Turn the gateway on, expose the vault as a bucket, and create an account and a key for the media server:

```bash
vh s3-gateway enable
vh s3-gateway bucket bind films --vault films --owner <owner> --mode local

vh user create jellyfin --role unprivileged
vh vault role assign films reader --user jellyfin --owner <owner>

vh s3-gateway creds create jellyfin-remote --user jellyfin \
  --scope vault-allowlist --default-role reader --selected-vault <vault id> --json
```

The key acts as the account `jellyfin` and can never do more than that account may: the account's `reader` role on the vault is the ceiling, and the key's own `reader` role and vault list narrow it to the vaults you name. For several vaults, bind each as a bucket, assign the role in each, and repeat `--selected-vault`. `--mode local` is for a vault on the server's disk; a vault backed by a bucket takes `remote_cache` ([Buckets](/s3-gateway/buckets)). The secret is printed once; `vh s3-gateway creds revoke <access key>` ends the access at the next request. If the account exists already from [Give The Media Server Its Own Account](#give-the-media-server-its-own-account), reuse it.

The gateway listens on the server itself and speaks plain HTTP. Another machine reaches it over HTTPS, through the S3 hostname of the managed web server: [Managed Nginx S3-Domain Endpoint](/s3-gateway/setup#managed-nginx-s3-domain-endpoint). That proxy already passes a film through as it arrives, without storing it.

Keep the library on the server's disk, as [above](#keep-the-library-on-the-servers-disk): a film that is only in the bucket is downloaded whole before the gateway can send its first byte.

### On The Media Server's Machine

Install `rclone` and `fuse3` (Ubuntu 24.04 has rclone 1.60, which this was measured with), and store the key where only the media server's user can read it:

```bash
sudo apt install rclone fuse3
sudo install -d -m 0755 /etc/rclone
sudo install -o jellyfin -g jellyfin -m 0600 /dev/null /etc/rclone/vaulthalla.conf
sudo install -d -o jellyfin -g jellyfin -m 0750 /srv/media/films
sudoedit /etc/rclone/vaulthalla.conf
```

```ini
[vaulthalla]
type = s3
provider = Other
access_key_id = VH...
secret_access_key = ...
endpoint = https://s3.vaulthalla.example.com
region = us-east-1
force_path_style = true
```

Mount the bucket with a systemd unit that runs as the media server's own user, `/etc/systemd/system/rclone-films.service`:

```ini
[Unit]
Description=Films vault, read-only (rclone)
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
User=jellyfin
Group=jellyfin
ExecStart=/usr/bin/rclone mount vaulthalla:films /srv/media/films \
    --config /etc/rclone/vaulthalla.conf \
    --read-only \
    --use-server-modtime
ExecStopPost=-/usr/bin/fusermount3 -uz /srv/media/films
SuccessExitStatus=143
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
```

- **The mount belongs to the media server's user and to nobody else.** Without `--allow-other`, only that user can enter it; root gets `Permission denied`. So no other program on the machine sees the library, and `/etc/fuse.conf` needs no `user_allow_other`.
- **`Type=notify`** makes the unit count as started only once the mount is there. `ExecStopPost` clears what a crashed rclone leaves behind, a mount point that answers `Transport endpoint is not connected`, so that the restart can mount again. `SuccessExitStatus=143` is how rclone 1.60 ends on an ordinary stop.
- **`--read-only`** refuses writes on that machine before they are sent; the key would refuse them anyway.

Then start the media server only while the mount is there, as for a mount on the same host. For Jellyfin:

```bash
sudo systemctl edit jellyfin
```

```ini
[Unit]
After=rclone-films.service
BindsTo=rclone-films.service

[Service]
ExecStartPre=/bin/sh -c 'grep -q " /srv/media/films .* - fuse.rclone " /proc/self/mountinfo'
Restart=on-failure
RestartSec=10
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now rclone-films.service
sudo systemctl add-wants rclone-films.service jellyfin.service
sudo systemctl restart jellyfin
```

`BindsTo` stops Jellyfin whenever the mount's unit stops or fails, and the `add-wants` line starts it again with the mount. `ExecStartPre` reads the kernel's mount table and never enters the mount, so it works as root and cannot hang. Point the library at `/srv/media/films` and apply the [Jellyfin settings](#jellyfin-settings-worth-changing) above; they hold here too.

### The rclone Settings That Matter

Measured with rclone 1.60 and one 50 GB film, on a server with 8 GB of memory sized as four CPU cores. rclone ran on the server's own machine, so the figures show what the server costs, without a network in between:

::docs-table[A 50 GB film through the rclone mount]{kind="generic"}
| | Measured |
| --- | --- |
| First byte of a film just opened | 0.3 s |
| `ffprobe` of the film | 0.3 s |
| A seek to a random position (24 of them) | 30 ms median, 62 ms the slowest |
| Reading from the start | 290 MiB/s |
| Four viewers at 120 Mbit/s, each jumping every 5 seconds | none fell behind; the slowest single read took 0.16 s |
| A new request while four viewers play | 17 ms median, 0.14 s the slowest |
| Server memory, four viewers | 71 MiB in all |
::

Through an HTTPS proxy set up like the managed web server's S3 endpoint, the same run read from the start at 226 MiB/s and was otherwise the same within a few milliseconds per request.

- **Leave rclone's read settings at their defaults.** With them a film being played is one request, which the gateway answers for as long as the player reads on and drops when it seeks. `--vfs-read-chunk-size 16M --vfs-read-chunk-size-limit 16M`, the usual advice for S3 servers that answer large ranges badly, turns that into a request for every 16 MiB, and each request has to be signed, checked and looked up: reading from the start fell from 290 to 200 MiB/s and `ffprobe` took more than twice as long. The server's memory is the same either way.
- **`--use-server-modtime`** takes a file's time from the listing. Without it rclone asks once more for every file it lists with its time, so a library scan costs a request per film on top of the listing.
- **No `--vfs-cache-mode`.** With the default (`off`), nothing that is read is stored on the media server's machine. `full` would keep copies of what was played on its disk, which is what this setup avoids.
- **A new film appears within five minutes.** rclone cannot be told of changes by an S3 server; it lists a folder again once its listing is older than `--dir-cache-time` (5 minutes by default).
- **A paused player costs the server nothing.** The gateway closes a connection that has taken no data for 60 seconds, and rclone asks again from the same position when playback resumes (0.3 s for the next 64 MiB, measured after a pause of 75 seconds). rclone's log then has a line `low level retry 1/10: unexpected EOF`, which is this and nothing else.
- **About sixteen films at once.** A film being played holds one of the gateway's connections, of which it serves at least 16 at a time; further requests wait for one to end.
- **The library can change while it is mounted.** The bucket lists the vault as it is at each listing, so a film added, renamed, moved, replaced or deleted in the vault (through its mount, the web console or a sync) is right in rclone's next listing of that folder, at most `--dir-cache-time` later. A film that is still being copied in is listed as an empty file and gets its size in the first listing after the copy is complete; a film being replaced stays the old film until then. A part-written film is never played.

### When The Vaulthalla Server Is Away

The mount stays, and so does the media server: rclone does not exit when it cannot reach the server, and it needs neither a remount nor a restart when the server is back. Measured with rclone 1.60 and its default of ten retries:

- **A restart or an upgrade of Vaulthalla** (the server away for 42 seconds): a film being played stood still for 51 seconds and went on from the same position, without an error.
- **While the server is away,** a folder listed in the last five minutes is still answered from rclone's memory. Any other folder, and any file that is opened, answers `Input/output error` after about 100 seconds. A folder never looks empty, so a scan during an outage fails; it does not find an empty library.
- **A film that is being read** when the server goes away for longer waits, and gets `Input/output error` after about 8 minutes. The player cannot be stopped during that wait except by stopping the mount (`systemctl restart rclone-films`, which restarts the media server with it).
- **When the server is back,** the next listing and the next read work at once.
- **A mount started while the server is away** comes up all the same, answers with the same errors, and works once the server is there. The two machines can boot in either order.

## Limits

- **Reads are not cached by the kernel.** Each read goes to the Vaulthalla daemon, which is what keeps decrypted bytes out of the page cache and lets every read be checked. A shared memory mapping (`mmap` with `MAP_SHARED`, which some databases use) is refused with `No such device`. A private mapping works, and the kernel holds what it maps for as long as it is mapped. Media players and scanners read ordinarily.
- **Opening for writing still decrypts the whole file**, to a working copy the size of the file under the service's state directory. Don't point tools that open files for writing (taggers that edit in place, `touch`) at a library of large films without that space.
- **The media server reads as fast as one request at a time per open file.** Several films, or several readers of one film, are served side by side, as many at a time as the mount has workers: two on a server with up to four CPU cores, about one for every two cores above that.
- **A download holds a worker until it is done.** So does the decryption for a program that opens a large file for writing. On a small server, two freed films being opened at the same moment make every other reader of the mount wait until one of them has arrived. Keeping the library on the disk rules that out.
- **Vaulthalla's own previews and shares don't use the mount** and were streamed already.
