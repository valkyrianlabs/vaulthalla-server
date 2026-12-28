import { formatBytes } from '@/lib/format'
import { randomId } from '@/lib/randomId'
import { ARCHIVED_TEXT } from '@/features/files/archivedText'
import { ON_SERVER_HEADER, waitUntilOnServer } from '@/features/files/onServer'
import type { EntryRef, FsSource } from '@/features/files/source'
import { QUOTA_HEADER, QUOTA_REFUSED } from '@/features/share/quota'
import { noteShortage } from '@/features/share/quotaStore'
import { addTask, controllers, friendly, HttpError, patch, useTransfers } from '@/features/files/transfers'
import { ensureVaultIdentity } from '@/features/vaults/identity/ensure'

// Why it can't start, from the status of the HEAD that asked (it has no body).
const refusal = (status: number, isDir: boolean) => {
  if (status === 401) return 'Your session has ended. Sign in again to download.'
  if (status === 403) return isDir ? 'You don’t have permission to download everything in this folder.' : 'You don’t have permission to download this.'
  if (status === 404) return 'This item no longer exists.'
  if (status === 409) return isDir ? 'This folder holds files archived in cloud storage. They must be restored first (vh fs restore), which takes hours.' : ARCHIVED_TEXT
  // Folder archives have no size cap, only an entry-count limit for the up-front listing.
  if (status === 413) return isDir ? 'This folder has too many items to download as one archive. Download its subfolders instead.' : 'This is too large to download.'
  if (status === 507) return 'This server’s disk has no room to download it from its bucket.'
  if (status === 429 || status === 503) return 'The server is busy. Try again in a moment.'
  return `Download failed (HTTP ${status})`
}

// Asks the server first with a HEAD (same URL, same authorization, no body), so a refusal (too many entries, gone, no
// permission) becomes a failed task instead of the browser navigating to an error page; then hands the URL to the
// browser's own download manager, which the server streams to. Files and folder ZIPs have no size cap, and both
// answer HEAD with their exact length (a folder's is computed from its listing, without reading any file).
export const download = async (source: FsSource, target: EntryRef, label: string, isDir: boolean) => {
  // A protected vault's HTTP lanes need this sign-in identity verified (design/core/identity-gates.md): ask first; a
  // dismissed check starts nothing (the dialog has said so).
  if (source.mode === 'auth' && source.vaultId && !(await ensureVaultIdentity(source.vaultId, 'download').catch(() => false))) return
  const id = randomId()
  let url = source.downloadUrl(target)
  addTask({
    id,
    kind: 'download',
    label: isDir ? `${label}.zip` : label,
    detail: isDir ? 'Listing folder' : 'Starting',
    status: 'running',
    bytesTotal: 0,
    bytesDone: 0,
    filesTotal: 1,
    filesDone: 0,
    startedAt: Date.now(),
    finishedAt: null,
    error: null,
    sourceKey: source.key,
  })
  try {
    const ask = () => fetch(url, { method: 'HEAD', credentials: 'same-origin', cache: 'no-store' })
    let probe = await ask()
    // 401: the server no longer knows this visitor; 404: a link that has ended also answers this way.
    if ((probe.status === 401 || probe.status === 404) && source.reopen) {
      // Their page says what is needed (a new code, or that the link has ended).
      if (!(await source.reopen())) return patch(id, { status: 'cancelled', finishedAt: Date.now(), detail: '' })
      url = source.downloadUrl(target)
      probe = await ask()
    }
    if (!probe.ok && noteShortage(probe.headers.get(QUOTA_HEADER))) {
      patch(id, { status: 'failed', finishedAt: Date.now(), error: QUOTA_REFUSED, detail: '' })
      return
    }
    // A HEAD carries no body: name the refusal from the status alone.
    if (!probe.ok) throw new HttpError(probe.status, refusal(probe.status, isDir))
    const size = Number(probe.headers.get('content-length') ?? '')
    // In the vault's buckets only: the server downloads the whole file before it sends the first byte.
    const place = probe.headers.get(ON_SERVER_HEADER)
    if (!isDir && place && place !== 'yes') {
      patch(id, { detail: `The server gets it from a bucket first (${formatBytes(size)})` })
      const controller = new AbortController()
      controllers.set(id, controller)
      await waitUntilOnServer(source.contentUrl(target, 'attachment'), controller.signal)
    }
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = isDir ? `${label}.zip` : label
    anchor.rel = 'noopener'
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    patch(id, {
      status: 'done',
      finishedAt: Date.now(),
      filesDone: 1,
      detail:
        Number.isFinite(size) && size > 0 ?
          `${formatBytes(size)}${isDir ? ' ZIP' : ''} · handed to your browser${isDir && place === 'no' ? '. Some files come from a bucket first' : ''}`
        : 'Handed to your browser',
    })
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError')
      return patch(id, { status: 'cancelled', finishedAt: Date.now(), detail: '' })
    patch(id, { status: 'failed', finishedAt: Date.now(), error: friendly(error), detail: '' })
    useTransfers.getState().setOpen(true)
  } finally {
    controllers.delete(id)
  }
}
