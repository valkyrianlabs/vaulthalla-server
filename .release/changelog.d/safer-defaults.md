- Vaults: `vaults.retention_window` is 1 day by default (was 5 minutes); a value in config.yaml stays.
- Web console: the share dialog starts with an end date in 30 days, which can be cleared.
- Config: the built-in defaults are the shipped config.yaml's values, checked by a test, and a missing group no longer
  stops the daemon.
