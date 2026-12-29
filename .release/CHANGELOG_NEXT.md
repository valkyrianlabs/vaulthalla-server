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

- Uploads in parts (browser, Desktop, upload links) into a vault with opaque storage name their own file in the content's header. They named
  another one, so the file could neither be opened nor sent ("object_mismatch").
- Sync, and attaching a first bucket, seal files again that were stored that way.
- Sealed content that another file had (a restored version) is sealed for the file that gets it.
