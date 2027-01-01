## Sync

- **A sync that is stopped says so, with what it had done.** When a bucket is paused or removed, sync is turned off for a vault, or the
  server stops, the run that is going on ends at that moment as `cancelled` and says why, for example "The bucket was paused." Until now
  it was a failure with a line meant for developers, or stayed open until the next start. A cancelled run counts neither as a failure nor
  as stalled.
- **A run keeps its figures through a restart or a crash.** `vh vault sync runs` showed 0 B for a run that was cut short after it had sent
  gigabytes. What a run has moved is now stored every ten seconds while it goes on, and the console says "Cancelled, 14 of 30 files" when
  the server is back.
- **The console tells failed runs from failed files.** A vault's overview had "Errors 24h 3" beside "Failed 24h 0". Now they are "Failed
  runs", "Failed files" and, in the operation queue, "Failed operations".
