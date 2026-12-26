'use client'

// sync.progress.changed by push (design/sync/progress.md), the pattern of health/findings/push.ts: one subscription for
// every vault this account may follow, held by the sidebar's Sync entry for as long as the console is open and shared by
// the Sync page and the vaults' own tabs. Each event carries all there is to show of its vault, so it goes into the
// cached sync.progress.get answer and nothing asks again. Only when the server refuses the subscription is it asked.

import { useCallback, useEffect, useSyncExternalStore } from 'react'
import { api } from '@/lib/session'
import { queryClient, useWs, wsKey } from '@/lib/query'
import { useHelloCapability } from '@/lib/hello'
import type { ConnectionStatus, Response } from '@/lib/ws/client'
import { PROGRESS_CAPABILITY, withEvent, type ProgressAnswer } from '@/features/vaults/progress/model'

// How often a page asks while the server doesn't push.
const PAGE_POLL_MS = 5_000
const KEY = wsKey('sync.progress.get', {})

// `waiting`: no answer to the subscription yet, or no connection.
type State = 'waiting' | 'pushed' | 'refused'

let holders = 0
let state: State = 'waiting'
// Bumped on every release and socket change, so a late answer for an older subscription is ignored.
let generation = 0
// Events that overtook the subscription's answer: they are newer than it.
let early: Record<string, unknown>[] = []
let detach: (() => void) | null = null
const listeners = new Set<() => void>()

const listen = (listener: () => void) => {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}
const current = () => state
const onServer = (): State => 'waiting'

const set = (next: State) => {
  if (state === next) return
  state = next
  for (const listener of listeners) listener()
}

const write = (answer: ProgressAnswer) => queryClient.setQueryData(KEY, answer as Response<'sync.progress.get'>)

const apply = (data: Record<string, unknown>) => {
  const answer = withEvent(queryClient.getQueryData<ProgressAnswer>(KEY), data)
  if (answer) write(answer)
}

const start = async () => {
  const mine = ++generation
  early = []
  try {
    const answer = await api.send('sync.progress.subscribe', {})
    if (mine !== generation) return
    write(answer)
    early.forEach(apply)
    set('pushed')
  } catch {
    if (mine === generation) set('refused')
  }
  early = []
}

const onMessage = (message: Record<string, unknown>) => {
  if (message.command !== 'sync.progress.changed' || !message.data || typeof message.data !== 'object') return
  const data = message.data as Record<string, unknown>
  if (state === 'pushed') apply(data)
  else early.push(data)
}

// A subscription ends with its socket; a new socket subscribes again.
const onStatus = (status: ConnectionStatus) => {
  if (status === 'open') {
    void start()
    return
  }
  generation++
  set('waiting')
}

const acquire = () => {
  if (++holders === 1) {
    const offMessage = api.onMessage(onMessage)
    const offStatus = api.subscribe(onStatus)
    detach = () => {
      offMessage()
      offStatus()
    }
    void start()
  }
  return () => {
    if (--holders > 0) return
    detach?.()
    detach = null
    generation++
    set('waiting')
    api.send('sync.progress.unsubscribe', {}).catch(() => undefined)
  }
}

export const useProgress = <T>(pollMs: number, select: (data: ProgressAnswer) => T) => {
  const capable = useHelloCapability(PROGRESS_CAPABILITY)
  useEffect(() => (capable ? acquire() : undefined), [capable])
  const now = useSyncExternalStore(listen, current, onServer)
  const query = useWs('sync.progress.get', {}, {
    enabled: capable && now === 'refused',
    retry: false,
    refetchInterval: pollMs,
    select,
  })
  return { capable, query, live: now !== 'waiting' && !query.error }
}

const whole = (data: ProgressAnswer) => data

// What the sync of every vault this account may follow is doing, live.
export const useSyncProgress = () => useProgress(PAGE_POLL_MS, whole)

// The same of one vault. `capable` false: an older server, nothing is asked.
export const useVaultProgress = (vaultId: number) =>
  useProgress(
    PAGE_POLL_MS,
    useCallback((data: ProgressAnswer) => ({ now: data.now, vault: data.vaults.find(v => v.vault_id === vaultId) }), [vaultId]),
  )
