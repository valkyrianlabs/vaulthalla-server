'use client'

// The packages of the console (package.*, fs.search).
import { api } from '@/lib/session'
import { invalidate, useWs } from '@/lib/query'
import type { WsContract } from '@/util/generated/wsContract'
import { toEntry, type Entry } from '@/features/files/entries'
import { toPackage, type PackageInfo } from '@/features/packages/model'
import type { Selection } from '@/features/packages/selection'

export const usePackages = () => useWs<'package.list', PackageInfo[]>('package.list', {}, { select: ({ packages }) => packages.map(toPackage), refetchInterval: 30_000 })

export const usePackage = (id?: string) => useWs('package.get', { id: id ?? '' }, { enabled: Boolean(id), staleTime: 0, gcTime: 0 })

export const usePackageOptions = () => useWs('package.options', {}, { staleTime: 60_000 })

export const refresh = () => invalidate('package.list', 'package.get', 'package.link')

// Where its recipient opens it: here, or at the linked server that hands it out.
const linkOf = ({ origin, url_path }: WsContract['package.link']['response']) => new URL(url_path, origin ?? window.location.origin).toString()

export const usePackageLink = (id: string, enabled: boolean) =>
  useWs<'package.link', string>('package.link', { id }, { enabled, staleTime: 60_000, select: linkOf })

export const packageUrl = async (id: string) => linkOf(await api.send('package.link', { id }))

export const packageAction = async (id: string, command: 'package.pause' | 'package.resume' | 'package.end' | 'package.delete') => {
  await api.send(command, { id })
  await refresh()
}

export const replaceLink = async (id: string) => {
  const link = await api.send('package.link.replace', { id })
  await refresh()
  return linkOf(link)
}

const picksOf = (selection: Selection) => selection.map(({ id, include }) => ({ entry_id: id, include }))

type Fields = Omit<WsContract['package.update']['payload'], 'id' | 'picks'>

// `selection` packs it again with what the picked folders hold now; left out, its contents stay as they are.
export const savePackage = async ({ id, vaultId, selection, ...fields }: Fields & { id?: string; vaultId: number; selection?: Selection; name: string }) => {
  const saved =
    id ?
      await api.send('package.update', { id, ...fields, ...(selection ? { picks: picksOf(selection) } : {}) })
    : await api.send('package.create', { vault_id: vaultId, ...fields, picks: picksOf(selection ?? []) })
  await refresh()
  return { url: saved.link ? linkOf(saved.link) : null }
}

export const repack = async (id: string) => {
  const { picks } = await api.send('package.get', { id })
  await api.send('package.update', { id, picks: picks.map(({ entry_id, include }) => ({ entry_id, include })) })
  await refresh()
}

export const searchVault = async (vaultId: number, query: string, signal?: AbortSignal): Promise<{ entries: Entry[]; more: boolean }> => {
  const { entries, more } = await api.send('fs.search', { vault_id: vaultId, query }, { signal })
  return { entries: entries.map(entry => toEntry(entry, '/')), more }
}
