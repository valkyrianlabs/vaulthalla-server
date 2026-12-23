// A file that is only in the vault's buckets: the server downloads all of it before it gives out the first byte. This
// asks for one byte, which starts that, and waits until the server has the file, however long it takes: the proxy in front
// of the daemon gives up on a silent answer after a minute, and the download goes on.
import { ARCHIVED_TEXT } from './archivedText.ts'

export const ON_SERVER_HEADER = 'x-vaulthalla-on-server'

const REFUSED: Readonly<Record<string, string>> = {
  content_archived: ARCHIVED_TEXT,
  fetch_no_space: 'This file is only in the vault’s bucket, and this server’s disk has no room for it. Free some space on the server, then try again.',
  fetch_budget: 'This file is only in the vault’s bucket, and the vault’s cost limit stopped the server from downloading it.',
}

// The reason in an answer that isn't the file; null when it names none a person can act on.
export const refusalIn = async (response: Response): Promise<string | null> => {
  const body = (await response.json().catch(() => null)) as { code?: unknown; error?: unknown } | null
  return (typeof body?.code === 'string' && REFUSED[body.code]) || null
}

const FAILED = 'The server couldn’t download this file from its bucket. Try again later.'
const MAX_STARTS = 4

export interface WaitDeps {
  fetch: (url: string, init: RequestInit) => Promise<Response>
  sleep: (ms: number, signal: AbortSignal) => Promise<void>
}

const sleep = (ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve, reject) => {
    const stop = () => {
      clearTimeout(timer)
      reject(new DOMException('Cancelled', 'AbortError'))
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', stop)
      resolve()
    }, ms)
    if (signal.aborted) stop()
    else signal.addEventListener('abort', stop, { once: true })
  })

const init = (method: string, signal: AbortSignal): RequestInit => ({ method, credentials: 'same-origin', cache: 'no-store', signal })

// Resolves once the server has the file. Throws an Error with a text for the person, or the AbortError.
export const waitUntilOnServer = async (
  url: string,
  signal: AbortSignal,
  deps: WaitDeps = { fetch: (u, i) => fetch(u, i), sleep },
): Promise<void> => {
  for (let starts = 0; starts < MAX_STARTS; starts++) {
    const response = await deps.fetch(url, { ...init('GET', signal), headers: { Range: 'bytes=0-0' } }).catch(error => {
      if (signal.aborted) throw error
      return null
    })
    if (response?.ok) {
      void response.body?.cancel().catch(() => undefined)
      return
    }
    // 502 and 504 are the proxy's, and no answer at all a dropped connection: the server may still be at it.
    if (response && response.status !== 502 && response.status !== 504) throw new Error((await refusalIn(response)) ?? FAILED)
    for (let state = 'arriving'; state === 'arriving'; ) {
      await deps.sleep(3000, signal)
      const head = await deps.fetch(url, init('HEAD', signal)).catch(error => {
        if (signal.aborted) throw error
        return null
      })
      if (!head || head.status === 502 || head.status === 504) continue
      if (!head.ok) throw new Error(FAILED)
      state = head.headers.get(ON_SERVER_HEADER) ?? 'yes'
      if (state === 'yes') return
    }
  }
  throw new Error(FAILED)
}
