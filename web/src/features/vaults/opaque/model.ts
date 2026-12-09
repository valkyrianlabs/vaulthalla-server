// Opaque vaults (#553; ws vault.opaque.*, ops::opaque_vaults): the pure parts of the console's read-only view. What a
// read-out reads as and the one action, the CLI dump command. Pure: see model.test.ts. Imports by relative path with
// the .ts extension (node --test).
import type { Response } from '@/lib/ws/client'
import { formatDateTime } from '../../../lib/format.ts'
import { OPAQUE_COPY as C } from './copy.ts'

export type OpaqueVault = Response<'vault.opaque.list'>['opaque_vaults'][number]

// The CLI writes the archive on the machine it runs on; the console never carries it.
export const dumpCommand = (vault: Pick<OpaqueVault, 'vault_id'>) =>
  `vh vault opaque dump ${vault.vault_id} ./opaque-vault-${vault.vault_id}.tar`

export const objectsText = (vault: Pick<OpaqueVault, 'object_count' | 'staged_count'>) =>
  C.objectCount(vault.object_count, vault.staged_count)

export const generationText = (vault: Pick<OpaqueVault, 'last_generation'>) =>
  vault.last_generation
    ? C.generation(vault.last_generation.generation, formatDateTime(vault.last_generation.received_at))
    : C.noGeneration

export const retentionText = (vault: Pick<OpaqueVault, 'retention'>) =>
  C.retention(vault.retention.effective, vault.retention.owner)

// Listed by display name, then number (names are the owner's and need not be unique).
export const sortVaults = (rows: readonly OpaqueVault[]): OpaqueVault[] =>
  [...rows].sort((a, b) => a.display_name.localeCompare(b.display_name) || a.vault_id - b.vault_id)

// Whether a storage figure's opaque_vault_count (stats.system.storage) says this server hosts any: the storage page
// shows its opaque vault tile only then, never at zero or while the count is unknown (null).
export const hostsOpaqueVaults = (count: unknown): boolean => typeof count === 'number' && Number.isFinite(count) && count > 0
