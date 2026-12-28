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
# Files on disk or in the cloud, a trash that keeps them, and share links through another server

S3 and R2 vaults have a new kind, hybrid: you choose for each folder whether it is stored on this server's disk too, or only in the
bucket. Deleted and replaced files stay in the trash for a day and can be restored. And a server that nobody can reach from outside
can now hand out its links and gifts through one that can be reached.

### Before you upgrade

- **Make a backup first**, as before every upgrade: `apt` changes the database, and going back to 1.43 means restoring that backup.
- **Do you clean up buckets by hand?** Vaults without upstream encryption now follow what is deleted there. The files go to the trash
  here. [A vault and its bucket follow each other](/vaults/sync) says how to keep them instead.
- **Some vaults upload files they never sent before.** The vault, health and `vh status` say how many and how large they are.
- **Deleted files use space for a day**, on the server and in the bucket. You can choose a shorter time.
- **Update Vaulthalla Desktop** to 0.17.0 for the matching pages. Older versions go on working.
