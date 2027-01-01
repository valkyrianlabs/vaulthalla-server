- Health findings carry evidence, subjects, opened_at, opened_count_7d and an explanation (health.findings.list, vh health);
  capability health.evidence
- New ws command health.events.list and `vh health events`: starts, version changes, finding transitions, failed syncs and audited
  configuration changes in a range of time
- system.health.unhealthy is replaced by one finding class per system check (system.health.*); migration 224 removes its stored
  marks and adds health_finding_event and server_start
- Findings are evaluated every minute without a subscriber, so that their history is complete
- Reading some dashboard cards only no longer drops acknowledgements of findings on the others
- ws: uptime_seconds in stats.system.health and the health.changed event
