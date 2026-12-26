import { api } from '@/lib/session'
import { invalidate } from '@/lib/query'
import { formatBytes, formatInt } from '@/lib/format'
import { notify } from '@/components/ui/Toast'
import { confirmed } from '@/features/trash/confirmed'

export const filesText = (n: number) => (n === 1 ? '1 file' : `${formatInt(n)} files`)

// Empties the trash of one vault or, one after the other, of several. Each vault's question is the server's own.
export const emptyTrash = async (vaults: readonly { id: number; name: string }[]) => {
  let files = 0
  let bytes = 0
  try {
    for (const vault of vaults) {
      const done = await confirmed(
        'trash_empty',
        { title: `Empty the trash of ${vault.name}?`, confirmLabel: 'Delete for good' },
        async confirm => {
          const { result } = await api.send('trash.empty', { vault_id: vault.id, all: true, confirm })
          files += result.files
          bytes += result.bytes
        },
      )
      if (!done) break
    }
    if (files) notify.success(`Deleted ${filesText(files)} for good`, formatBytes(bytes))
  } catch (e) {
    notify.error(e)
  } finally {
    await invalidate('trash.server.get', 'trash.list', 'stats.vault.retention', 'stats.system.retention')
  }
}
