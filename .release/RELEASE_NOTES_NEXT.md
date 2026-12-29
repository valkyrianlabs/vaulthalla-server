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

# Uploads into encrypted cloud vaults

A file uploaded through the browser, Desktop or an upload link into a vault with [opaque
storage](/vaults/s3-r2-vaults#upstream-encryption) was stored, but could neither be opened nor sent to the bucket. Sync said
"object_mismatch" for it. That affected every encrypted S3/R2 vault created since 1.22, because they use opaque storage by default.
Files written through the mounted folder, the command line, the S3 gateway or sync were not affected.

- **New uploads** are stored correctly and go to the bucket.
- **Files stored this way before** repair themselves: the next sync encrypts each once more on the server and then sends it. Nothing has to
  be uploaded again. A file of 100 GB needs that much free space for a moment.
- **Adding a first bucket to a local vault** no longer stops at a file that was uploaded through the browser.
- **An older version restored as a new file** can be opened and sent too.
