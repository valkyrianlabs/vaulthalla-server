'use client'

// sync.progress.changed by push (design/sync/progress.md), the pattern of health/findings/push.ts, for one vault: while a
// view of it is mounted this session follows it, and each event carries all there is to show, so it goes into the cached
// sync.progress.get answer and nothing asks again. When the server ends the subscription or the socket drops, the read
// polls until a new one stands.

import { useCallback, useEffect, useSyncExternalStore } from 'react'
import { api } from '@/lib/session'
import { queryClient, useWs, wsKey } from '@/lib/query'
import { useHelloCapability } from '@/lib/hello'
import type { ConnectionStatus } from '@/lib/ws/client'
import type { Response } from '@/lib/ws/client'
import { answerFrom, PROGRESS_CAPABILITY, type ProgressAnswer } from '@/features/vaults/progress/model'

const POLL_MS = 5_000

class Follower {
  private holders = 0
  private subscribed = false
  // Bumped on every release and socket change, so a late answer for an older subscription is ignored.
  private generation = 0
  private detach: (() => void) | null = null
  private readonly listeners = new Set<() => void>()

  constructor(private readonly vaultId: number) {}

  readonly listen = (listener: () => void) => {
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }
  readonly isSubscribed = () => this.subscribed

  private set(next: boolean) {
    if (this.subscribed === next) return
    this.subscribed = next
    for (const listener of this.listeners) listener()
  }

  private write(answer: ProgressAnswer) {
    queryClient.setQueryData(wsKey('sync.progress.get', { vault_id: this.vaultId }), answer as Response<'sync.progress.get'>)
  }

  private async start() {
    const mine = ++this.generation
    try {
      const answer = await api.send('sync.progress.subscribe', { vault_id: this.vaultId })
      if (mine !== this.generation || this.holders === 0) return
      this.write(answer)
      this.set(true)
    } catch {
      if (mine === this.generation) this.set(false)
    }
  }

  private readonly onMessage = (message: Record<string, unknown>) => {
    if (message.command !== 'sync.progress.changed' || !message.data || typeof message.data !== 'object') return
    const data = message.data as Record<string, unknown>
    if (data.subscribed === false && data.vault_id === this.vaultId) {
      // The account may no longer follow the vault: ask again, and be refused.
      this.generation++
      this.set(false)
      void queryClient.invalidateQueries({ queryKey: wsKey('sync.progress.get', { vault_id: this.vaultId }) })
      return
    }
    const answer = answerFrom(data, this.vaultId)
    if (answer) this.write(answer)
  }

  // A subscription ends with its socket; a new socket subscribes again.
  private readonly onStatus = (status: ConnectionStatus) => {
    if (status === 'open') {
      if (this.holders > 0) void this.start()
      return
    }
    this.generation++
    this.set(false)
  }

  readonly acquire = () => {
    if (++this.holders === 1) {
      const offMessage = api.onMessage(this.onMessage)
      const offStatus = api.subscribe(this.onStatus)
      this.detach = () => {
        offMessage()
        offStatus()
      }
      void this.start()
    }
    return () => {
      if (--this.holders > 0) return
      this.detach?.()
      this.detach = null
      this.generation++
      this.set(false)
      api.send('sync.progress.unsubscribe', { vault_id: this.vaultId }).catch(() => undefined)
    }
  }
}

const followers = new Map<number, Follower>()
const followerOf = (vaultId: number) => {
  let follower = followers.get(vaultId)
  if (!follower) followers.set(vaultId, (follower = new Follower(vaultId)))
  return follower
}

// What the sync of the vault's buckets is doing, live. `capable` false: an older server, nothing is asked.
export const useVaultProgress = (vaultId: number) => {
  const capable = useHelloCapability(PROGRESS_CAPABILITY)
  const follower = followerOf(vaultId)
  useEffect(() => (capable ? follower.acquire() : undefined), [capable, follower])
  const subscribed = useSyncExternalStore(follower.listen, follower.isSubscribed, () => false)
  const query = useWs('sync.progress.get', { vault_id: vaultId }, {
    enabled: capable,
    retry: false,
    staleTime: subscribed ? Infinity : 0,
    refetchInterval: subscribed ? false : POLL_MS,
    select: useCallback((data: Response<'sync.progress.get'>) => ({ now: data.now, vault: data.vaults[0] }), []),
  })
  return { capable, query }
}
