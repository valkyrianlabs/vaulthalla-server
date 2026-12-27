// What an upload does once it was started, loaded with `import()` from transfers.ts, so that no page pays for it before.

import { normalizePath, parentOf } from '@/features/files/paths'
import type { FsSource } from '@/features/files/source'
import { HttpError, patch, refreshListing, UploadReport, useTransfers, type PickedFile } from '@/features/files/transfers'
import type { PlannedFile } from '@/features/files/upload/replace'
import { ensureVaultIdentity } from '@/features/vaults/identity/ensure'

const SESSION_MAX_FILES = 500
const SESSION_MAX_BYTES = 4 * 1024 ** 3
const CONCURRENCY = 3
const RETRIES = 3

const readError = async (response: Response, fallback: string) => {
  const text = (await response.text().catch(() => '')).trim()
  return new HttpError(response.status, text.length && text.length < 400 ? text : fallback)
}

const retryable = (error: unknown) =>
  !(error instanceof DOMException && error.name === 'AbortError') &&
  (!(error instanceof HttpError) || error.status >= 500 || error.status === 408 || error.status === 429)

const sleep = (ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve, reject) => {
    const timer = setTimeout(resolve, ms)
    signal.addEventListener('abort', () => {
      clearTimeout(timer)
      reject(new DOMException('Cancelled', 'AbortError'))
    })
  })

const putFile = (url: string, file: File, signal: AbortSignal, onBytes: (delta: number) => void) =>
  new Promise<void>((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    let seen = 0
    const abort = () => xhr.abort()
    signal.addEventListener('abort', abort, { once: true })
    xhr.open('PUT', url)
    xhr.withCredentials = true
    xhr.setRequestHeader('Content-Type', file.type || 'application/octet-stream')
    xhr.upload.onprogress = event => {
      const loaded = Math.min(file.size, event.loaded)
      if (loaded > seen) {
        onBytes(loaded - seen)
        seen = loaded
      }
    }
    const done = (error?: Error) => {
      signal.removeEventListener('abort', abort)
      if (error) {
        // Roll back this attempt's progress so a retry doesn't double count.
        if (seen) onBytes(-seen)
        reject(error)
      } else {
        if (file.size > seen) onBytes(file.size - seen)
        resolve()
      }
    }
    xhr.onload = () =>
      xhr.status >= 200 && xhr.status < 300
        ? done()
        : done(new HttpError(xhr.status, xhr.responseText?.trim() || `Upload failed (HTTP ${xhr.status})`))
    xhr.onerror = () => done(new HttpError(0, 'Network error while uploading'))
    xhr.onabort = () => done(new DOMException('Cancelled', 'AbortError'))
    xhr.send(file)
  })

const chunkFiles = (files: PickedFile[]) => {
  const chunks: PickedFile[][] = []
  let current: PickedFile[] = []
  let bytes = 0
  for (const item of files) {
    if (current.length && (current.length >= SESSION_MAX_FILES || bytes + item.file.size > SESSION_MAX_BYTES)) {
      chunks.push(current)
      current = []
      bytes = 0
    }
    current.push(item)
    bytes += item.file.size
  }
  if (current.length) chunks.push(current)
  return chunks
}

const runBounded = async <T,>(items: T[], limit: number, signal: AbortSignal, worker: (item: T) => Promise<void>) => {
  let next = 0
  let failure: unknown = null
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length && !failure && !signal.aborted) {
        const item = items[next++]
        try {
          await worker(item)
        } catch (error) {
          failure ??= error
        }
      }
    }),
  )
  if (failure) throw failure
  if (signal.aborted) throw new DOMException('Cancelled', 'AbortError')
}

export interface UploadRun {
  id: string
  source: FsSource
  target: string
  files: PickedFile[]
  signal: AbortSignal
  onBytes: (delta: number) => void
  // Listings to load again, also after a failure.
  touchedDirs: Set<string>
}

export const runUpload = async ({ id, source, target, files: picked, signal, onBytes, touchedDirs }: UploadRun) => {
  signal.throwIfAborted()
  let files: PlannedFile[] = picked
  const fullPath = (item: PickedFile) => normalizePath(`${target}/${item.relativePath || item.file.name}`)
  for (const item of files) touchedDirs.add(parentOf(fullPath(item)))

  // Names that are taken: one question for all of them (upload/replace.ts). A share link has none; there, and with an older
  // server, a taken name is refused.
  const askFirst = async (vaultId: number) => {
    const { planUpload } = await import('@/features/files/upload/replace')
    const plan = await planUpload(vaultId, target, files, signal, question =>
      useTransfers.setState(state => {
        if (!question) return { questions: state.questions.filter(q => q.task !== id) }
        const asked = state.questions.some(q => q.task === id)
        return { questions: asked ? state.questions.map(q => (q.task === id ? { task: id, question } : q)) : [...state.questions, { task: id, question }] }
      }),
    )
    files = plan.files
    if (plan.note) patch(id, { replaced: plan.note })
    for (const item of plan.unchanged) onBytes(item.file.size)
    if (plan.unchanged.length) patch(id, task => ({ filesDone: task.filesDone + plan.unchanged.length }))
  }

  // Servers with `http.upload.resumable` take parts through /upload/sessions (upload/resumable.ts, loaded on demand);
  // false means "use the whole-file flow below".
  const uploadResumably = async () => {
    let resumable: typeof import('@/features/files/upload/resumable')
    try {
      resumable = await import('@/features/files/upload/resumable')
    } catch {
      return false
    }
    const outcome = await resumable.uploadResumable({
      source,
      items: files.map(item => ({ file: item.file, path: fullPath(item), ifMatch: item.ifMatch })),
      signal,
      onBytes,
      onFileDone: () => patch(id, task => ({ filesDone: task.filesDone + 1 })),
      onFinishing: finishing => patch(id, { status: finishing ? 'finishing' : 'running' }),
      onNote: note => patch(id, { note }),
    })
    if (outcome === 'unsupported') return false
    refreshListing(source, touchedDirs)
    if (outcome.error) {
      patch(id, { failures: outcome.failures })
      throw new UploadReport(outcome.error)
    }
    return true
  }

  // A protected vault's HTTP lanes need this sign-in identity verified (design/core/identity-gates.md): ask first.
  if (source.mode === 'auth' && source.vaultId && !(await ensureVaultIdentity(source.vaultId, 'upload')))
    throw new DOMException('Cancelled', 'AbortError')
  if (source.mode === 'auth' && source.vaultId) await askFirst(source.vaultId)
  if (!files.length) return patch(id, { unchanged: true })
  patch(id, { status: 'running', startedAt: Date.now() })
  if (await uploadResumably()) return
  for (const chunk of chunkFiles(files)) {
    const prepared = chunk.map((item, index) => {
      const full = fullPath(item)
      return { item, fileId: `f${index}`, path: parentOf(full), filename: full.split('/').at(-1) as string }
    })
    const start = await fetch(`/upload/session${source.uploadQuery}`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      signal,
      body: JSON.stringify(
        source.uploadSessionBody(prepared.map(p => ({ path: p.path, filename: p.filename, size: p.item.file.size, mime: p.item.file.type || null, fileId: p.fileId }))),
      ),
    })
    if (!start.ok) throw await readError(start, 'The server refused the upload')
    const session = (await start.json()) as { upload_id?: string }
    const uploadId = session.upload_id
    if (!uploadId) throw new Error('The server did not open an upload session')
    const base = `/upload/${encodeURIComponent(uploadId)}`

    try {
      await runBounded(prepared, CONCURRENCY, signal, async p => {
        for (let attempt = 0; ; attempt++) {
          try {
            await putFile(`${base}/files/${encodeURIComponent(p.fileId)}${source.uploadQuery}`, p.item.file, signal, onBytes)
            break
          } catch (error) {
            if (attempt >= RETRIES || !retryable(error)) throw error
            await sleep(800 * 2 ** attempt, signal)
          }
        }
        patch(id, task => ({ filesDone: task.filesDone + 1 }))
      })
      patch(id, { status: 'finishing' })
      const finish = await fetch(`${base}/finish${source.uploadQuery}`, { method: 'POST', credentials: 'same-origin' })
      if (!finish.ok) throw await readError(finish, 'The server could not finish the upload')
      patch(id, { status: 'running' })
      refreshListing(source, touchedDirs)
    } catch (error) {
      void fetch(`${base}${source.uploadQuery}`, { method: 'DELETE', credentials: 'same-origin' }).catch(() => undefined)
      throw error
    }
  }
}
