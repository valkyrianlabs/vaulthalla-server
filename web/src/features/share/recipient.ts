import type { PublicShare } from '@/models/linkShare'

export type RecipientKind = 'download' | 'dropbox' | 'browser'

// What a recipient of this link gets. A download link is the download and nothing else, whatever operations it grants;
// every other link goes by its operations.
export const recipientKind = (share: Pick<PublicShare, 'link_type' | 'target_type'>, ops: ReadonlySet<string>): RecipientKind => {
  if (share.link_type === 'download') return 'download'
  return share.target_type === 'directory' && ops.has('upload') && !ops.has('list') ? 'dropbox' : 'browser'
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
