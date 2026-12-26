---
title: Filesystem Access
navTitle: Filesystem Access
description: The ways to reach vault files - the FUSE mount on Linux, vh fs (ls, get, put, mkdir, mv, rm), the web console and the S3 gateway - plus the mount's permission model, mount modes and the options on macOS.
order: 205
status: published
tags:
  - vaults
  - fuse
  - filesystem
  - platform
---

# Filesystem Access

Every vault can be reached through the web console, `vh fs` and the S3 gateway on every platform. On Linux, vaults are also a real filesystem: the daemon mounts them through its own FUSE driver, and ordinary programs read and write them as files. This page compares the ways in, explains the Linux mount and its permission model, and says what to use on macOS, where the server never mounts vaults.

:::toc[On this page]{depth="2" theme="compact"}
:::

## Ways To Reach Vault Files

Every way in checks the same Vaulthalla roles and permissions: a user sees only the vaults and paths their roles allow.

::docs-table[Ways to reach vault files]{kind="matrix"}
| Way in | Use it for | Linux | macOS |
| --- | --- | --- | --- |
| Mount at `/mnt/vaulthalla` (FUSE) | Ordinary programs, shells and editors that expect files | yes | no |
| `vh fs` over the CLI socket | Scripts and single-file transfers: list, download, upload, create folders, move and delete | yes | yes |
| Web console | Browsing, uploads, downloads, previews and shares | yes | yes |
| [S3 gateway](/s3-gateway) | Sync clients and tools that speak S3: AWS CLI, rclone, MinIO mc, backup tools, bulk transfers | yes | yes |

The macOS server never mounts vaults. Finder access comes from Vaulthalla Desktop, a separate app; see [On macOS](#on-macos).

## Use `vh fs`

`vh fs` reads and writes vault files without a mount, through the control socket. It moves single files; for bulk transfers use the S3 gateway. The full reference, with options and exit codes, is [vh fs](/cli/fs).

::docs-table[vh fs commands]{kind="generic"}
| Task | Command | Effect |
| --- | --- | --- |
| List a folder, or show one file | `vh fs ls <vault> <path>` | Read-only. |
| Download a file | `vh fs get <vault> <path> -o <file>` | Writes the local file atomically, only when the whole file arrived intact. |
| Upload a file | `vh fs put <vault> <local-file> <path> [--overwrite]` | Stores nothing unless the whole file arrives. `--overwrite` replaces an existing file and needs Overwrite on it. |
| Create a folder | `vh fs mkdir <vault> <path>` | Creates one folder in an existing one. |
| Move or rename | `vh fs mv <vault> <from> <to>` | Never replaces an entry at the destination. |
| Delete | `vh fs rm <vault> <path> [--recursive]` | Moves a file to the vault's [trash](/vaults/trash), from where `vh trash restore` brings it back. A folder that isn't empty needs `--recursive`. |

`mkdir`, `mv` and `rm` do what the web console's folder, move, rename and delete actions do, with the same permissions and audit events.

## The Linux Mount

The daemon mounts every vault you can reach under:

```text
/mnt/vaulthalla
```

It is a FUSE 3 filesystem (`fuse.vaulthalla-fuse`) mounted with `allow_other` and `auto_unmount`, served by the daemon itself. A process reading or writing it is identified by its Linux uid, mapped to a Vaulthalla user, and checked against the same roles and permissions as the console and the CLI: a user sees only the vaults and paths their roles allow.

Bytes stay encrypted at rest. The mount is the decrypting view:

- **Opening a file to read it** copies nothing. The encrypted file is read in place, each 64 KiB chunk authenticated before a byte of it is returned, so the first byte of a large file comes at once and a seek anywhere costs one read. A reader keeps the version it opened if the file is replaced meanwhile.
- **Opening a file to write it** decrypts it into a private working copy (`0600`, inside the service's state directory, itself encrypted under a key held only in memory) shared by all handles on that file, readers included, and closing, `fsync` or the last release seals it back with a fresh IV. A copy that fails to seal is kept aside rather than lost.

[Serve A Media Library From A Vault](/vaults/media-library) has the details for programs that read large files, such as a media server.

### Check The Mount

```bash
mount | grep vaulthalla
ls /mnt/vaulthalla
df -h -x fuse.vaulthalla-fuse     # list other filesystems without touching the mount
```

If the mount is stale after an unclean daemon stop, see [FUSE Mount Fails](/linux/troubleshooting#fuse-mount-fails).

:::callout[Don't probe the mount from scripts]{variant="warning"}
If the daemon is wedged, filesystem calls into the mount can block. Scripts and monitoring should not `stat` the mount point blindly. Use `vh status`, which reports the mount state without entering it.
:::

## Mount Modes

`mount.mode` in [config.yaml](/reference/configuration) records which mount the operator intends:

::docs-table[mount.mode values]{kind="generic"}
| Mode | Meaning | Shipped |
| --- | --- | --- |
| `multiuser` | One mount for every local user, each checked by uid. | Linux (the default there) |
| `service_private` | A mount only the service account can use, for internal tools. | Not provided on any platform |
| `disabled` | No mount; storage is served over HTTP, WebSocket, the CLI and S3 only. | macOS (the only mode there) |

An unknown value refuses to start rather than silently becoming another mode. On macOS, `multiuser` or `service_private` does not stop the daemon: it runs as `disabled` and logs a `[config]` warning saying so; set the key to `disabled` or remove it to clear the warning. `vh status` reports the configured mode and the actual state separately (for example `mount: disabled -> disabled`, or `mount: multiuser -> mounted`), and health never reports a mount that isn't there.

## On macOS

The macOS server never mounts vaults: it has no FUSE bridge, does not use macFUSE, and Finder shows no Vaulthalla volume from it. Finder access comes from Vaulthalla Desktop, a separate app for each Mac user: it shows the vaults you choose in Finder through Apple's File Provider, with every operation checked by the server under your own Vaulthalla account. It works with a server on the same Mac or on another machine; see [Vaulthalla Desktop: Finder](https://vaulthalla.io/docs/desktop/finder). `vh status` says so on its mount line:

```text
  mount: disabled -> disabled — the server never mounts on this platform; Finder access is provided by Vaulthalla Desktop
```

Without Desktop, or from scripts and other tools, use:

- **The web console** for browsing, uploads, downloads, previews and shares.
- **`vh fs`** for scripts and the command line: `ls`, `get`, `put`, `mkdir`, `mv` and `rm` over the CLI socket, with the same permissions as the console. See [Use `vh fs`](#use-vh-fs).
- **The S3 gateway** for tools and sync clients that speak S3. See [S3 Gateway](/s3-gateway).

HTTP uploads on macOS stage in a private directory under the service's state root instead of going through a mount, so the console works fully without one.
