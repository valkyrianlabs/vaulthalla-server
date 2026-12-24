- Serve folder ZIPs with byte ranges and a strong ETag, so that interrupted downloads continue; honour
  `If-Match` on all file downloads.
- End running share downloads when their link is revoked, disabled or rotated, or sharing is switched off.
