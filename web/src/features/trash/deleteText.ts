import { api } from '@/lib/session'

// The end of the question before a delete: what of it can be undone, in the server's words. Null when it doesn't say. In a
// file of its own, loaded when somebody deletes: the file list is in the first load.
export const deleteText = async (vaultId: number, paths: string[]) => {
  try {
    return (await api.send('trash.check', { vault_id: vaultId, paths })).check.text
  } catch {
    return null
  }
}
