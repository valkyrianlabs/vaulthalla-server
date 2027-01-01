- New: health finding system.storage.sync_stalling (warning) for a bucket whose last three sync runs all stalled
- Fix: sync runs asked for by a person are recorded with trigger manual and those after local writes with schedule; webhook only for
  bucket notifications
- Fix: stalled, failed and cancelled sync runs record their operations and bytes; error_message no longer holds log prefixes or XML
- Fix: ordinary answers such as ENOTEMPTY from rmdir no longer count as filesystem errors
- Fix: sync_failing names vaults and counts the failures; failed and stalled operations say why and which, without paths
- Fix: no trend point after now; one file activity per upload through the mount (migration 226 adds its index)
