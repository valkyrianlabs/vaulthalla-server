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

# Large files through upload links

Somebody with an upload link can now send you files of any size, however long that takes.

- **No hidden limit.** A link without a limit of its own refused every file over 64 MiB, and the page said "You don't have permission to
  upload here." Now it takes what the server and the vault have room for. If you did set a limit, the page says what it is.
- **Uploads that take hours.** Until now an upload through a link ended after an hour, or after six at the latest. It now goes on for as
  long as something arrives.
- **Broken connections.** When the visitor's laptop sleeps or a server restarts, the page opens the link again by itself and goes on
  where it was. Before, it deleted what had been sent.
- **Files of up to 5 TB**, in every kind of upload. The limit was 68.7 GB.

Links you have already sent work as they are. If a link leads through another server (Proxy Mirror), update both.
