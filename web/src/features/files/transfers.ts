'use client'

import { create } from 'zustand'
import { queryClient } from '@/lib/query'
import { onSessionReset } from '@/lib/session'
import { randomId } from '@/lib/randomId'
import { normalizePath } from '@/features/files/paths'
import type { FsSource } from '@/features/files/source'
import type { ReplaceQuestion } from '@/features/files/upload/replace'
import { RESUME_STORAGE_KEY } from '@/features/files/upload/resumeStore'

export interface PickedFile {
  file: File
  // Path relative to the drop/upload target, including any folder structure ("photos/2024/a.jpg").
  relativePath: string
}

export type TaskStatus = 'queued' | 'running' | 'finishing' | 'done' | 'failed' | 'cancelled'

export interface TransferTask {
  id: string
  kind: 'upload' | 'download'
  label: string
  detail: string
  status: TaskStatus
  bytesTotal: number
  bytesDone: number
  filesTotal: number
  filesDone: number
  startedAt: number
  finishedAt: number | null
  error: string | null
  sourceKey: string
  // Shown under an active upload (e.g. resuming an earlier session).
  note?: string | null
  // Everything was there already, with the same content: nothing was sent.
  unchanged?: boolean
  // What it did about names that were taken, when nobody was asked. Stays once it is done.
  replaced?: string | null
  // Per-file errors of a batch that partly failed ("path: reason").
  failures?: string[]
}

interface TransferState {
  tasks: TransferTask[]
  open: boolean
  // Uploads that wait for an answer about names that are taken; the first one is on the screen.
  questions: { task: string; question: ReplaceQuestion }[]
  setOpen: (open: boolean) => void
  clearFinished: () => void
}

export const useTransfers = create<TransferState>(set => ({
  tasks: [],
  open: false,
  questions: [],
  setOpen: open => set({ open }),
  clearFinished: () => set(state => ({ tasks: state.tasks.filter(isActive) })),
}))

export const isActive = (task: TransferTask) => task.status === 'queued' || task.status === 'running' || task.status === 'finishing'

export const patch = (id: string, update: Partial<TransferTask> | ((task: TransferTask) => Partial<TransferTask>)) =>
  useTransfers.setState(state => ({
    tasks: state.tasks.map(task => (task.id === id ? { ...task, ...(typeof update === 'function' ? update(task) : update) } : task)),
  }))

export const addTask = (task: TransferTask) =>
  useTransfers.setState(state => ({ tasks: [task, ...state.tasks.filter(t => isActive(t) || Date.now() - (t.finishedAt ?? 0) < 30 * 60_000)].slice(0, 50) }))

export const controllers = new Map<string, AbortController>()

export const cancelTask = (id: string) => controllers.get(id)?.abort()

onSessionReset(() => {
  for (const controller of controllers.values()) controller.abort()
  useTransfers.setState({ tasks: [], open: false, questions: [] })
  try {
    sessionStorage.removeItem(RESUME_STORAGE_KEY)
  } catch {}
})

// Never let a tab close silently drop an upload.
if (typeof window !== 'undefined') {
  window.addEventListener('beforeunload', event => {
    if (useTransfers.getState().tasks.some(task => task.kind === 'upload' && isActive(task))) {
      event.preventDefault()
      event.returnValue = ''
    }
  })
}

// A message already written for the user (a resumable batch's summary): shown as is.
export class UploadReport extends Error {}

export class HttpError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message)
  }
}

export const friendly = (error: unknown) => {
  if (error instanceof UploadReport) return error.message
  const message = error instanceof Error ? error.message : String(error)
  const lower = message.toLowerCase()
  if (lower.includes('already exists')) return 'A file with that name already exists here.'
  if (lower.includes('exceeds') && (lower.includes('quota') || lower.includes('available vault storage'))) return 'This upload is larger than the vault has room for.'
  if (lower.includes('session not found')) return 'The upload session expired on the server. Try again.'
  return message
}

export const refreshListing = (source: FsSource, dirs: Set<string>) => {
  for (const dir of dirs) void queryClient.invalidateQueries({ queryKey: ['fs', source.key, dir] })
  void queryClient.invalidateQueries({ queryKey: ['fs', source.key], refetchType: 'none' })
}

// Uploads into `targetDir`. Large drops are split into several server sessions so no session holds thousands of
// files or runs for hours; each file retries transient failures; cancelling aborts in-flight PUTs and discards
// the staged session on the server.
export const startUpload = (source: FsSource, targetDir: string, files: PickedFile[]) => {
  if (!files.length) return
  const target = normalizePath(targetDir)
  const nested = files.some(f => f.relativePath.includes('/'))
  if (nested && !source.caps.folders) throw new Error('Folders can’t be uploaded here. Upload individual files instead.')

  const id = randomId()
  const controller = new AbortController()
  controllers.set(id, controller)
  const bytesTotal = files.reduce((sum, f) => sum + f.file.size, 0)
  const label = files.length === 1 ? files[0].file.name : `${files.length} files`
  addTask({
    id,
    kind: 'upload',
    label,
    detail: `to ${target === '/' ? source.rootLabel : target}`,
    status: 'queued',
    bytesTotal,
    bytesDone: 0,
    filesTotal: files.length,
    filesDone: 0,
    startedAt: Date.now(),
    finishedAt: null,
    error: null,
    sourceKey: source.key,
  })
  useTransfers.getState().setOpen(true)

  const touchedDirs = new Set<string>([target])
  const onBytes = (delta: number) => patch(id, task => ({ bytesDone: Math.max(0, task.bytesDone + delta) }))

  // The code comes when the first upload starts: every page loads this module, and its first load has a budget.
  void import('@/features/files/upload/run')
    .then(({ runUpload }) => runUpload({ id, source, target, files, signal: controller.signal, onBytes, touchedDirs }))
    .then(() => patch(id, { status: 'done', finishedAt: Date.now(), bytesDone: bytesTotal }))
    .catch(error => {
      const cancelled = error instanceof DOMException && error.name === 'AbortError'
      patch(id, { status: cancelled ? 'cancelled' : 'failed', finishedAt: Date.now(), error: cancelled ? null : friendly(error) })
      refreshListing(source, touchedDirs)
    })
    .finally(() => controllers.delete(id))
  return id
}

// The code comes when the first download starts: every page loads this module.
export const startDownload = async (...args: Parameters<typeof import('@/features/files/download').download>) =>
  (await import('@/features/files/download')).download(...args)
