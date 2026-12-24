- Sync passes skip files created through the mount that were never sealed, and uploads read the file's current row, so a
  long pass no longer fails on a file replaced after it was planned.
