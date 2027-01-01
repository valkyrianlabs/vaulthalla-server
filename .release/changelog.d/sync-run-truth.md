- Fix: a sync run left open when the server stopped is closed at the next start (cancelled, with the reason), so its vault no longer reads stalled
- Fix: a vault reads stalled only until a later run of the same bucket finishes; active_run_count and its ages no longer include stalled runs
- sync.event_audit_max_entries limits successful sync runs only; others stay for sync.event_audit_retention_days, for each vault its
  newest sync.event_audit_max_entries (migration 225)
