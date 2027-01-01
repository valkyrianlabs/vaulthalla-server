// What a page visited before is called, from its address alone. Pure: see places.test.ts.

export interface Known {
  // Every page of the console with a name of its own, by address.
  pages: Map<string, { label: string; hint?: string }>
  vaults: Map<number, string>
}

const TABS: Record<string, string> = { access: 'access', shares: 'shares', sync: 'sync and cost', gateway: 'gateway', settings: 'settings' }

const decode = (part: string) => {
  try {
    return decodeURIComponent(part)
  } catch {
    return part
  }
}

// Null for what has no name here (a role or a credential by its number) or isn't there any more.
export const placeName = (path: string, { pages, vaults }: Known): { label: string; hint: string } | null => {
  const page = pages.get(path)
  if (page) return { label: page.label, hint: page.hint ?? '' }
  const [area, ...rest] = path.split('/').filter(Boolean).map(decode)
  const vault = vaults.get(Number(rest[0]))
  if (area === 'files' && vault) {
    const folders = rest.slice(1)
    return folders.length ? { label: folders.at(-1)!, hint: ['Files', vault, ...folders.slice(0, -1)].join(' › ') } : { label: vault, hint: 'Files' }
  }
  if (area === 'vaults' && vault) return { label: `${vault} ${TABS[rest[1]] ?? 'overview'}`, hint: 'Vault' }
  if (area === 'users' && rest.length === 1 && rest[0] !== 'new') return { label: rest[0], hint: 'User' }
  return null
}
