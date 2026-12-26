## Safer defaults

- **A deleted vault can be restored for a day.** New installs keep a deleted vault for 1 day instead of 5 minutes before
  its data is removed. **Delete now** still removes it at once. A server that has `vaults.retention_window` in its
  `config.yaml` keeps its value; to change it, open **Settings** in the web console.
- **New share links end after 30 days.** The share dialog in the web console starts with an end date 30 days from now.
  Move it, or clear it for a link that works until you revoke it. Existing links don't change, and neither do links made
  through the API without a date.
- **A line missing from `config.yaml` now means the value the shipped file has.** For a few settings the server used
  another value. This matters only if your file lacks one of these lines: `websocket_server.port` (now 36969) and
  `http_preview_server.port` (now 36970), `http_preview_server.max_preview_size_mb` (now 512),
  `sync.event_audit_max_entries` (now 5000), `vaults.retention_window` (now 1 day),
  `services.connection_lifecycle_manager.unauthenticated_timeout_seconds` (now 60), or a level under
  `logging.log_levels` (now the quieter one a server without that section has). To keep the old value, add the line.
- **The server starts without the groups** `services.db_sweeper`, `services.connection_lifecycle_manager`,
  `caching.thumbnails`, `auditing.audit_log`, `auditing.encryption_waivers` and `auditing.files_trashed`. Leaving one out
  used to stop it.
