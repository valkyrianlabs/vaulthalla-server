'use client'

import React, { useEffect, useState } from 'react'
import Link from 'next/link'
import { usePathname, useRouter } from 'next/navigation'
import { useHelloCapability } from '@/lib/hello'
import { useCan } from '@/lib/permissions'
import { useWs, useWsMutation } from '@/lib/query'
import { useSession } from '@/lib/session'
import { Button } from '@/components/ui/Button'

// What the server said last, for this account: with it the line is there as the page is drawn.
const MEMORY = 'vaulthalla-ui-setup-line'
const remembered = (user: number | undefined) => {
  try {
    const [id, status] = (localStorage.getItem(MEMORY) ?? '').split(' ')
    return id === String(user) ? status : undefined
  } catch {
    return undefined
  }
}

// Where the setup guide shows itself (features/setup): a new server leads its first administrator to it, once, from the
// page a sign-in lands on; one that was left early or came with an upgrade is one line. Anything else opens it from
// Settings. Never in the way of a link somebody followed to another page, and it never pushes down a page that is
// there already: what the server says now counts from the next page on.
export const SetupGuideNotice = () => {
  const superAdmin = useCan({ superAdmin: true })
  const known = useHelloCapability('setup.guide', superAdmin)
  const state = useWs('setup.guide.state', null, { enabled: superAdmin && known, staleTime: Infinity, retry: false })
  const user = useSession(s => s.user?.id)
  const pathname = usePathname() ?? ''
  const router = useRouter()
  // /files goes on to the first vault's root.
  const landing = /^\/files(\/\d+)?$/.test(pathname)
  const status = state.data?.status
  const [line, setLine] = useState(() => ({ pathname, status: status ?? remembered(user) }))
  if (line.pathname !== pathname) setLine({ pathname, status: status ?? line.status })
  const update = useWsMutation('setup.guide.update', { invalidates: ['setup.guide.state'], onSuccess: () => setLine({ pathname, status: 'dismissed' }) })

  useEffect(() => {
    if (status === 'new' && landing) router.replace('/setup')
  }, [status, landing, router])

  useEffect(() => {
    if (!status) return
    try {
      localStorage.setItem(MEMORY, `${user} ${status}`)
    } catch {
      // Then the line comes with the second page.
    }
  }, [status, user])

  if (!superAdmin || (line.status !== 'offered' && line.status !== 'started' && line.status !== 'later')) return null
  const upgraded = line.status === 'offered'
  return (
    <div role="status" data-testid="setup-guide-notice" className="mb-5 flex flex-wrap items-center gap-x-4 gap-y-3 rounded-card border border-accent-line bg-accent-soft px-4 py-3 text-sm">
      <p className="min-w-64 flex-1 text-fg-muted">
        <span className="font-medium text-fg">{upgraded ? 'New: a guide through this server’s settings.' : 'The setup isn’t finished.'}</span>{' '}
        {upgraded ? 'It shows what is set today and what you may not expect. Nothing changes unless you change it.' : 'Your answers are kept.'}
      </p>
      <div className="flex items-center gap-2">
        <Button variant="ghost" size="sm" loading={update.isPending} onClick={() => update.mutate({ status: 'dismissed' })}>
          {upgraded ? 'No, thanks' : 'Don’t show again'}
        </Button>
        <Button asChild size="sm">
          <Link href="/setup">{upgraded ? 'Open the guide' : 'Go on'}</Link>
        </Button>
      </div>
    </div>
  )
}
