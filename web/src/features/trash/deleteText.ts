import { api } from '@/lib/session'
import { deletedText } from '@/models/trash'

// The end of the question before a delete: how long it can be undone. Null when the server doesn't say. In a file of its
// own, loaded when somebody deletes: the file list is in the first load.
export const deleteText = async (vaultId: number) => {
  try {
    const { trash } = await api.send('trash.list', { vault_id: vaultId, limit: 1 })
    return deletedText(trash.keep)
  } catch {
    return null
  }
}
