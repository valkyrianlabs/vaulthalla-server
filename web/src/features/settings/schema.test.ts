import { test } from 'node:test'
import assert from 'node:assert/strict'
import { needsRestart } from './schema.ts'

test('asks for a restart only for settings the daemon reads once at start', () => {
  for (const path of [
    'websocket_server.port',
    's3_gateway.host',
    'services.db_sweeper.sweep_interval_minutes',
    'services.connection_lifecycle_manager.sweep_interval_seconds',
    'auditing.audit_log.rotate_max_size_bytes',
    'logging.levels.subsystem_levels.db',
    'database.pool_size',
  ])
    assert.equal(needsRestart(path), true, path)
  for (const path of [
    'websocket_server.max_connections',
    'http_preview_server.max_preview_size_bytes',
    'services.connection_lifecycle_manager.idle_timeout_minutes',
    'sharing.enabled',
    'caching.max_size_bytes',
    'auditing.files_trashed.retention_days',
    'auditing.audit_log_of_somebody_else.retention_days',
  ])
    assert.equal(needsRestart(path), false, path)
})
