<!--
vl-release staged changelog: package-facing changes for the NEXT release.
Maintained continuously while working; `vlr prepare` renders it into debian/changelog
and resets this file to this template.

Format: one "- " bullet per change (concise, technical). Indent continuation lines.
Optional "## Section" headings group bullets; if used, every bullet must be under one.
One level of nested "  - " detail bullets is allowed. Consolidate; don't paste commit logs.

Parallel changes: add a file per change to .release/changelog.d/ (same format) instead of
editing this file; `vlr prepare` merges them in.
-->

- Uploads through a share link: a link that names no size limit has none. It used to take files of up to 64 MiB and say "You don't have
  permission to upload here."
- An upload through a link may take as long as it needs. Every part keeps the visitor's session open for another day, and the clean-up of
  abandoned uploads leaves the ones alone that are still running after six hours.
- When a visitor's connection breaks during an upload, the page opens the link again and goes on, instead of deleting what was sent.
- One file can have up to 5 TB instead of 68.7 GB, in every upload.
- A link that refuses a file because of its own limits says why: `share_file_too_large` (413), `share_file_type` and `share_upload_full` (403).
