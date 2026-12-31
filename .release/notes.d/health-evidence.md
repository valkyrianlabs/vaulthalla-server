## Health

- **Findings say why.** Each health finding has the numbers that raised it, the limit they passed and the time they cover, and
  names what it is about: which worker pool is full and how many jobs wait, which vault can't use its storage and why, which
  errors the filesystem returned, which backlog cleanup is behind on, the last error of a failing sync or operation.
- **"System health is degraded" is gone.** Each check of the system is a finding of its own, such as "A background service is not
  running", and names the service, vault or listener. `vh health` and monitoring that uses its exit status can report more than one
  finding where there was one. If you silenced or acknowledged `system.health.unhealthy`, the upgrade removes that, since the
  server can't know which check you meant: silence the one you mean.
- **Since when, and how often.** A finding shows when it began and how often it did in the last 7 days. The server checks each
  minute, whether or not anybody looks, and keeps this history for 90 days.
- **`vh health events`** lists what happened on the server, newest first: starts, version changes, findings that began or ended,
  failed syncs and, for accounts that may see the audit trail, configuration changes. It shows what happened near a time, not
  what caused what.
- **What it means and what to try.** `vh health` adds steps to try and commands to look closer to each finding.
- A health check that can't run no longer ends the acknowledgements of the findings it raised before.
