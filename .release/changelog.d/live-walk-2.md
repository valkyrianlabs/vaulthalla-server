- Fix: errors of fs moves and renames end with the reason; system.operations.failed_recent takes it from behind the paths, so a file's
  name is never read as one
- Fix: console: stalled rounds on the Sync page, recovered vaults without an old stall, interrupted sync runs, Health's checks at 1024 px
- Fix: remedies "See its last syncs" run vh vault sync runs; vh health leaves out a count of 0
