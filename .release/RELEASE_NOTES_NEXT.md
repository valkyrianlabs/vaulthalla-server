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
# Opaque copies: a second server can hold a vault as ciphertext only

This release adds opaque copies. A linked server can keep one of your vaults as ciphertext only, with no usable keys,
so a server you want to keep your data on but not trust with it can still be where you recover from. Your server
publishes the copy after every change, and you can rebuild the vault from it with your recovery kit, over the link or
from a dump after the original server is gone. The release also adds retention for orphaned keyed mirrors, removes the
price budget option `--no-require-verified-catalog`, and makes bucket restores stop instead of rebuilding blind when a
read fails.

**Use Vaulthalla Desktop 0.13.0 or later with this server.** The released Desktop 0.12.0's Cost screen reads a price
budget field this server no longer sends, so it can't show budget policies (see Storage costs below). Opaque copies,
and the retention ask and report for copies and mirrors, need both linked servers on this release.
