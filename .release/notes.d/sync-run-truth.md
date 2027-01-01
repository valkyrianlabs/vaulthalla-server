## Health

- **A vault no longer stays "stalled" after it recovered.** One sync run that stalled, or one the server was stopped in, kept a vault
  stalled for as long as the run was recorded. Now the next run that finishes settles it. A run cut short by a stop or a crash is
  closed when the server starts again: it ends at its last sign of life, says that the server stopped, and isn't counted as an error.
- **Failed sync runs are kept for the whole 30 days.** `sync.event_audit_max_entries` now limits only the runs that succeeded. Until
  now a busy server dropped failed runs just as fast, often within two days. A vault keeps at most that many runs that didn't
  succeed, so one that stalls on every pass can't fill the history. What was already removed doesn't come back.
