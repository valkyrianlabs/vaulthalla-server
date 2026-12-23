'use client'

import { invalidate, useWs } from '@/lib/query'
import { useCan } from '@/lib/permissions'
import { VAULT_EDIT } from '@/features/vaults/hooks'
import type { ProviderCredential } from '@/features/vaults/model'
import { bucketsMoving } from '@/models/bucketRules'
import { type Bucket } from '@/models/vaultBuckets'

// Every bucket of a vault with its state, access, last sync and what it still lacks. The server answers from its own
// records: asking costs no request to any provider.
export const useBuckets = (vaultId: number, enabled = true) =>
  useWs(
    'vault.remote.list',
    { vault_id: vaultId },
    {
      enabled,
      retry: false,
      select: data => (data.remotes ?? []) as Bucket[],
      refetchInterval: query => (bucketsMoving(query.state.data?.remotes as Bucket[] | undefined) ? 5_000 : 30_000),
    },
  )

export const refreshBuckets = () =>
  invalidate('vault.remote.list', 'vault.remote.status', 'storage.vault.get', 'storage.vault.list', 'stats.system.storage', 'stats.vault.sync')

// Where a vault is kept: editing it and the right to rotate encryption keys, as core requires (requireAttach). The
// vault's own sync permission and the credential's are the server's to check.
export const useCanManageBuckets = () => {
  const edit = useCan(VAULT_EDIT)
  const keys = useCan({ permission: 'admin.keys.encryption.rotate' })
  return edit && keys
}

// The credential's provider when the bucket's row doesn't carry it (storage.vault.list).
export const bucketProvider = (
  bucket: { provider?: string; api_key_id: number },
  credentials: ProviderCredential[] | undefined,
): string => bucket.provider || credentials?.find(c => c.api_key_id === bucket.api_key_id)?.provider || 'S3'
