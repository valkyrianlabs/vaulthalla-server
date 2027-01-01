'use client'

import React, { useState } from 'react'
import dynamic from 'next/dynamic'
import Link from 'next/link'
import { api } from '@/lib/session'
import type { Payload } from '@/lib/ws/client'
import { invalidate } from '@/lib/query'
import { Button } from '@/components/ui/Button'
import { InlineError } from '@/components/ui/State'
import { Leaves } from '@/components/ui/Leaves'
import { RollingText } from '@/components/ui/RollingText'
import { notify } from '@/components/ui/Toast'
import { patchOf, RESTART_COMMAND, type Change } from '@/features/settings/changes'
import { useDraft } from '@/features/settings/draft'
import { validate } from '@/features/settings/fields'
import { settingHref, settingId, type GroupId } from '@/features/settings/groups'
import type { JsonObject } from '@/features/settings/patch'

const ReviewDialog = dynamic(() => import('@/features/settings/ReviewDialog'), { ssr: false })

// What is changed in all groups, on every page of the settings while there is something to save.
export const SaveBar = ({ settings, changes, here }: { settings: JsonObject; changes: Change[]; here?: GroupId }) => {
  const { edits, drop } = useDraft()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [reviewing, setReviewing] = useState(false)
  if (!changes.length) return null

  const restarts = changes.filter(c => c.restart).length
  const wrong = changes.filter(c => validate(c.setting.def.type, c.value))

  const save = async () => {
    setBusy(true)
    setError(null)
    try {
      await api.send('settings.update', patchOf(settings, edits) as Payload<'settings.update'>)
      await invalidate('settings.get', 'email.config.get', 's3.gateway.status')
      setReviewing(false)
      drop(edits)
      notify.success('Settings saved', '/etc/vaulthalla/config.yaml was updated.')
      if (restarts) notify.info('Restart to apply', `Some changes take effect after \`${RESTART_COMMAND}\`.`)
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div
      data-testid="settings-save-bar"
      data-bottom-bar
      className="glass-strong rounded-panel animate-arrive data-leaving:animate-shrink-out sticky bottom-3 z-30 order-last mt-5 flex flex-wrap items-center gap-3 px-4 py-3">
      <div className="min-w-0 flex-1 basis-52 text-sm">
        <span className="text-fg font-medium">
          <RollingText text={changes.length} /> unsaved change{changes.length === 1 ? '' : 's'}
        </span>
        {restarts ?
          <span className="text-fg-subtle">
            {' '}
            · {restarts} need{restarts === 1 ? 's' : ''} a restart
          </span>
        : null}
        {wrong.length ?
          <span className="text-danger block text-xs">
            Fix:{' '}
            {wrong.map(({ setting }, i) => {
              const text = `${setting.def.label} (${setting.section.label})`
              return (
                <React.Fragment key={setting.key}>
                  {i ? ', ' : null}
                  {/* In this group a plain anchor: only that tells the page to go there again. */}
                  {setting.group.id === here ?
                    <a className="underline" href={`#${settingId(setting.key)}`}>
                      {text}
                    </a>
                  : <Link className="underline" href={settingHref(setting)}>
                      {text}
                    </Link>
                  }
                </React.Fragment>
              )
            })}
          </span>
        : null}
        {error && !reviewing ?
          <InlineError error={error} className="mt-2" />
        : null}
      </div>
      <div className="grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:items-center">
        <Button variant="ghost" onClick={() => drop()} disabled={busy}>
          Discard
        </Button>
        <Button onClick={() => setReviewing(true)} disabled={busy}>
          Review changes
        </Button>
        <Button
          variant="primary"
          className="col-span-2"
          onClick={() => void save()}
          loading={busy}
          disabled={wrong.length > 0}>
          Save changes
        </Button>
      </div>
      {reviewing ?
        <ReviewDialog
          changes={changes}
          busy={busy}
          error={error}
          blocked={wrong.length > 0}
          onSave={() => void save()}
          onClose={() => setReviewing(false)}
        />
      : null}
      <Leaves here />
    </div>
  )
}
