- Sync runs without an error store NULL error fields and no longer count as errors in sync health (#698)
- Database cache hit ratio (60 min, never a finding), deadlocks and temp bytes (24 h) and the FUSE error rate (60 min) are
  measured over a window instead of a lifetime
- ws: DbStats adds deadlocks_24h and temp_bytes_24h, cache_hit_ratio covers the last 60 minutes; FuseStatsSnapshot adds ops_60m,
  alertable_errors_60m and alertable_error_rate_60m
- Operation findings are independent; cancelled operations no longer degrade the card
- Dashboard cards that can't be built raise "<card id>.unavailable"
- Queued or running work no longer degrades the Operations card or raises system.operations.active_work; the class is gone and
  migration 223 removes its stored marks
