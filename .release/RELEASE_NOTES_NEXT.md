# Gifts, and first-class Jellyfin streaming from encrypted vaults

<!--
vl-release staged release notes: the user-facing story of the NEXT release.
Maintained continuously while working; `vlr prepare` promotes it into the release notes
history (and the GitHub release) and resets this file to this template.

Format: the first line is "# <release title>" WITHOUT a version number (vlr adds it).
Everything after the title is the Markdown release body. Describe the resulting behavior
for users and operators; keep it representative of what actually ships.

Parallel changes: add a file per change to .release/notes.d/ (and .release/changelog.d/)
instead of editing this file; `vlr prepare` appends them below this body. The title here
is still required; the body may then be empty.
-->

It's Christmas Eve, so this release opens with Gifts. It also makes an encrypted vault a proper home for a Jellyfin library.

## Gifts

- **Gifts: send somebody a selection of files and folders as one download.** Pick them anywhere in a vault, add a message, and
  send one link. The person who gets it sees a page with its name, what is inside and a single download, and nothing else of
  your vault. The **Gifts** page shows every gift from draft to end: how long it is active, how often it was downloaded, with
  pause, extend, end, and copying or replacing the link. Confirming the recipient's email address with a one-time code is
  optional and uses your operator email.
- **Gifts tells you when a gift is no longer what you wrapped.** One with files that were deleted, or that you may no longer read,
  is marked **Incomplete**, and you see which files have new content, were moved, or are new in the folders you picked.
- Nothing is copied or stored for a gift: the ZIP is put together while it is sent, and a download that breaks off can be
  continued.

## Jellyfin from an encrypted vault

- **Jellyfin can run on another machine and stream straight from a vault.** The films stay encrypted on the Vaulthalla
  server. The media server mounts the vault read-only through the S3 gateway, with a key that reads only the vaults you
  select, and stores none of it. Plex and other media servers work the same way.
- **Playback and seeking hold up with several viewers.** The server sends a film as it reads it instead of loading it into
  memory: 71 MiB of server memory while reading a 50 GB film, and a jump to another scene in about 30 ms.
- **Your folders and file names appear as they are,** also for vaults whose cloud copies have opaque names, and changes
  show at once.

[Serve A Media Library From A Vault](/vaults/media-library) has the setup, for the same server and for another machine.
The details are under S3 gateway below.
