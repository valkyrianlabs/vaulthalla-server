import { test } from 'node:test'
import assert from 'node:assert/strict'
import { needsRestart, rootOf, SECTIONS } from './schema.ts'

test('asks for a restart only for settings the daemon reads once at start', () => {
  for (const path of [
    'websocket_server.port',
    's3_gateway.host',
    'services.db_sweeper.sweep_interval_minutes',
    'services.connection_lifecycle_manager.sweep_interval_seconds',
    'auditing.audit_log.rotate_max_size_bytes',
    'logging.levels.subsystem_levels.db',
    'database.pool_size',
    'sync.worker_threads',
    'sync.max_concurrent_passes',
    'transfer.commit_workers',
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

test('a setting moved to a section of its own keeps its place in config.yaml', () => {
  const section = SECTIONS.find(s => s.key === 'public_addresses')!
  assert.equal(rootOf(section), 'sharing')
  // Else it is shown twice, once as a setting nobody knows.
  assert.ok(SECTIONS.find(s => s.key === 'sharing')?.hiddenKeys?.includes(section.fields[0].key))
})

test('the switches people look for are not behind Advanced', () => {
  const fields = SECTIONS.flatMap(s => [
    ...s.fields.map(f => ({ path: `${rootOf(s)}.${f.key}`, f })),
    ...(s.groups ?? []).flatMap(g => g.fields.map(f => ({ path: `${rootOf(s)}.${g.key}.${f.key}`, f }))),
  ])
  const at = (path: string) => fields.find(({ path: p }) => p === path)!.f
  for (const path of ['websocket_server.port', 's3_gateway.enabled', 'auth.mfa.policy', 'auth.identity_check.all_vaults', 'sharing.enabled', 'sharing.public_urls', 'vaults.retention_window', 'caching.max_size_bytes', 'services.connection_lifecycle_manager.idle_timeout_minutes'])
    assert.ok(!at(path).advanced, path)
  for (const path of ['database.pool_size', 'logging.levels.subsystem_levels.db', 'pricing.storage_rates_api.timeout_ms'])
    assert.ok(at(path).advanced, path)
})

test('the limit for pictures has a name, says what it is, and applies at once', () => {
  const field = SECTIONS.find(s => s.key === 'preview')?.fields.find(f => f.key === 'max_render_pixels')
  assert.equal(field?.label, 'Largest picture to preview')
  assert.match(field?.hint ?? '', /Width times height/)
  // What the server takes (Config.hpp): anything else it would clamp.
  assert.deepEqual(field?.type, { kind: 'int', unit: 'pixels', min: 1_000_000, max: 1_000_000_000 })
  assert.equal(needsRestart('preview.max_render_pixels'), false)
})

test('every nested preview setting has a name and an explanation, and says when it waits for a restart', () => {
  const groups = SECTIONS.find(s => s.key === 'preview')?.groups ?? []
  const keys = groups.flatMap(g => g.fields.map(f => `preview.${g.key}.${f.key}`))
  // Config.hpp's PreviewMediaConfig, PreviewDeriveConfig and PreviewTextConfig, without helper_dir, which the server takes from config.yaml only.
  assert.deepEqual(keys.sort(), [
    'preview.derive.failure_ttl_hours', 'preview.derive.max_concurrency', 'preview.derive.max_cpu_seconds', 'preview.derive.max_output_bytes',
    'preview.derive.max_queue', 'preview.derive.max_ram_bytes', 'preview.derive.wall_timeout_seconds',
    'preview.media.hwaccel', 'preview.media.integrity', 'preview.media.remote', 'preview.media.transcode', 'preview.text.max_edit_bytes',
  ])
  for (const f of groups.flatMap(g => g.fields)) assert.ok(f.hint, f.key)
  // waitsForRestart in core/src/ops/Config.cpp.
  assert.deepEqual(keys.filter(needsRestart), ['preview.derive.failure_ttl_hours', 'preview.derive.max_concurrency', 'preview.media.integrity', 'preview.media.remote'])
})
