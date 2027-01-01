'use client'

import { queryClient, useWs, useWsMutation, wsKey } from '@/lib/query'
import { notify } from '@/components/ui/Toast'
import { PINS_KEY, layoutOf, pinsOf, toggled } from '@/features/health/overview/pins'

// The account's pinned trends. A change shows at once and is taken back when the server refuses it.
export const usePins = () => {
  const query = useWs('dashboard.preferences.get', PINS_KEY, { staleTime: Infinity, retry: false })
  const save = useWsMutation('dashboard.preferences.update', {
    toPayload: (pins: string[]) => ({ ...PINS_KEY, layout: layoutOf(pins) }),
    onSuccess: answer => {
      queryClient.setQueryData(wsKey('dashboard.preferences.get', PINS_KEY), answer)
    },
  })
  const stored = pinsOf(query.data?.preferences.layout)
  const pins = save.isPending && save.variables ? save.variables : stored
  const toggle = (key: string) => {
    const next = toggled(pins, key)
    if (next !== pins) save.mutate(next, { onError: error => notify.error(error, 'The pinned trends were not saved') })
  }
  return { pins, toggle, ready: query.isSuccess }
}
