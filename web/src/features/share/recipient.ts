import type { PublicShare } from '@/models/linkShare'
import { splitToken } from './shareLocation.ts'

export type RecipientKind = 'download' | 'dropbox' | 'browser'

// What a recipient of this link gets. A download link is the download and nothing else, whatever operations it grants;
// every other link goes by its operations.
export const recipientKind = (share: Pick<PublicShare, 'link_type' | 'target_type'>, ops: ReadonlySet<string>): RecipientKind => {
  if (share.link_type === 'download') return 'download'
  return share.target_type === 'directory' && ops.has('upload') && !ops.has('list') ? 'dropbox' : 'browser'
}

// The address a download link's bytes come from: the link's own, or, where an address had to be confirmed, one with the
// session that did it. Neither needs this page's socket or a cookie, so the browser's Resume goes on after a restart or
// with the tab closed; the page's own address answers 401 then, and the browser throws away what it had.
export const sessionlessUrl = (share: Pick<PublicShare, 'access_mode'>, link: string, sessionToken: string | null) => {
  const { token, via } = splitToken(link)
  const key = share.access_mode === 'public' ? token : sessionToken
  return key ? `/download/link?t=${encodeURIComponent(key)}${via ? `&via=${encodeURIComponent(via)}` : ''}` : null
}

// What a download link hands the browser: always the share's root, never a path from the URL fragment. A file is
// addressed and named by its own entry when the server described it, as in the file browser.
export const rootDownload = <Entry extends { id?: number; path: string; name: string }>(
  targetType: PublicShare['target_type'],
  rootLabel: string,
  file: Entry | null,
) => {
  const isDir = targetType === 'directory'
  if (!isDir && file) return { target: file, label: file.name || rootLabel, isDir }
  return { target: '/', label: rootLabel, isDir }
}
