'use client'

import {
  QueryClient,
  useMutation,
  useQuery,
  type QueryKey,
  type UseQueryOptions,
} from '@tanstack/react-query'
import { api, onSessionReset } from '@/lib/session'
import type { Command, Payload, Response } from '@/lib/ws/client'
import { isAway } from '@/lib/ws/errors'

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      gcTime: 5 * 60_000,
      // Refusals and missing objects won't change on retry; transport hiccups usually do.
      retry: (failures, error) => failures < 2 && isAway(error),
      refetchOnWindowFocus: false,
      // Polling never runs in a hidden tab.
      refetchIntervalInBackground: false,
    },
    mutations: { retry: false },
  },
})

onSessionReset(() => queryClient.clear())

// Back after the server was away: what couldn't be read meanwhile is read now, and not with the next poll.
api.subscribe(status => {
  if (status === 'open') void queryClient.refetchQueries({ type: 'active', predicate: q => isAway(q.state.error) })
})

export const wsKey = <C extends Command>(command: C, payload?: Payload<C>): QueryKey =>
  payload === undefined || payload === null ? [command] : [command, payload]

type WsQueryOptions<C extends Command, T> = Omit<UseQueryOptions<Response<C>, Error, T>, 'queryKey' | 'queryFn'>

// One cached, deduplicated ws read. Pass `refetchInterval` to poll (ref-counted across components, paused when hidden).
export function useWs<C extends Command, T = Response<C>>(command: C, payload: Payload<C>, options: WsQueryOptions<C, T> = {}) {
  return useQuery<Response<C>, Error, T>({
    queryKey: wsKey(command, payload),
    queryFn: ({ signal }) => api.send(command, payload, { signal }),
    ...options,
  })
}

export const fetchWs = <C extends Command>(command: C, payload: Payload<C>) =>
  queryClient.fetchQuery({ queryKey: wsKey(command, payload), queryFn: ({ signal }) => api.send(command, payload, { signal }) })

// Drop every cached read of these commands (any payload) so mounted views refetch. What changes the vaults changes both lists.
export const invalidate = (...commands: Command[]) =>
  Promise.all(
    commands.flatMap(c => (c === 'storage.vault.list' ? [c, 'storage.vault.accessible.list'] : [c])).map(c => queryClient.invalidateQueries({ queryKey: [c] })),
  )

interface WsMutationOptions<C extends Command, V> {
  // Builds the ws payload from the mutation input; defaults to passing the input through.
  toPayload?: (input: V) => Payload<C>
  invalidates?: Command[]
  onSuccess?: (data: Response<C>, input: V) => void | Promise<void>
}

export function useWsMutation<C extends Command, V = Payload<C>>(command: C, options: WsMutationOptions<C, V> = {}) {
  return useMutation<Response<C>, Error, V>({
    mutationKey: [command],
    mutationFn: input => api.send(command, options.toPayload ? options.toPayload(input) : (input as unknown as Payload<C>)),
    onSuccess: async (data, input) => {
      await invalidate(...(options.invalidates ?? []))
      await options.onSuccess?.(data, input)
    },
  })
}
