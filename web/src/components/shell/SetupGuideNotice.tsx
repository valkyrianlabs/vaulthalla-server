'use client'

import React, { useEffect } from 'react'
import Link from 'next/link'
import { usePathname, useRouter } from 'next/navigation'
import { useHelloCapability } from '@/lib/hello'
import { useCan } from '@/lib/permissions'
import { useWs, useWsMutation } from '@/lib/query'
import { Button } from '@/components/ui/Button'

// Where the setup guide shows itself (features/setup): a new server leads its first administrator to it, once, from the
// page a sign-in lands on; one that was left early or came with an upgrade is one line. Anything else opens it from
// Settings. Never in the way of a link somebody followed to another page.
export const SetupGuideNotice = () => {
  const superAdmin = useCan({ superAdmin: true })
  const known = useHelloCapability('setup.guide', superAdmin)
  const state = useWs('setup.guide.state', null, { enabled: superAdmin && known, staleTime: Infinity, retry: false })
  const update = useWsMutation('setup.guide.update', { invalidates: ['setup.guide.state'] })
  const router = useRouter()
  // /files goes on to the first vault's root.
  const landing = /^\/files(\/\d+)?$/.test(usePathname() ?? '')
  const status = state.data?.status

  useEffect(() => {
    if (status === 'new' && landing) router.replace('/setup')
  }, [status, landing, router])

  if (status !== 'offered' && status !== 'started' && status !== 'later') return null
  const upgraded = status === 'offered'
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
