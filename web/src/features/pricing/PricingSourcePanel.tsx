'use client'

import React from 'react'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { InlineError, QueryState } from '@/components/ui/State'
import { StatusLine } from '@/components/ui/Notice'
import { notify } from '@/components/ui/Toast'
import { formatDateTime } from '@/lib/format'
import { PricingSourceChoice } from '@/features/pricing/PricingSourceChoice'
import {
  choiceOf,
  managedBotLine,
  PRICING_SOURCE_COPY,
  setPricingSource,
  statusLine,
  usePricingSource,
  usePricingStatus,
  type PricingChoice,
  type PricingSourceStatus,
} from '@/features/pricing/source'

const when = (iso: string | null | undefined) => formatDateTime(iso)

const StatusFacts = ({ status }: { status: PricingSourceStatus }) => (
  <div className="space-y-2 text-sm" data-testid="pricing-status">
    <p className="flex flex-wrap items-center gap-2">
      <Badge tone={status.state === 'current' ? 'ok' : 'warn'}>{status.state}</Badge>
      <span className="text-fg-muted">{statusLine(status)}</span>
    </p>
    <p className="text-fg-subtle text-xs" data-testid="pricing-managed-bot">
      {managedBotLine(status.managed_bot)}
      {status.managed_bot.last_publish_at ? ` Last published ${when(status.managed_bot.last_publish_at)}.` : ''}
    </p>
    {status.disabled ?
      <p className="text-fg-subtle text-xs">Pricing is administratively disabled (pricing.enabled: false) in config.yaml.</p>
    : null}
    {status.active_catalog ?
      <dl className="text-fg-subtle grid grid-cols-[9rem_minmax(0,1fr)] gap-x-3 gap-y-1 text-xs">
        <dt>Publisher</dt>
        <dd className="truncate font-mono" title={status.active_catalog.publisher_id}>
          {status.active_catalog.publisher_id.slice(0, 16)}… ({status.active_catalog.origin})
        </dd>
        <dt>Published</dt>
        <dd>{when(status.active_catalog.generated_at)}</dd>
        <dt>Expires</dt>
        <dd>{when(status.active_catalog.expires_at)}</dd>
        {status.providers.map(p => (
          <React.Fragment key={p.provider}>
            <dt className="truncate">{p.provider}</dt>
            <dd>
              {p.confirmed_at ? `confirmed ${when(p.confirmed_at)}` : 'no price check stated'}
              {p.last_check_failed ? `; last check failed${p.failing_since ? ` since ${when(p.failing_since)}` : ''}` : ''}
            </dd>
          </React.Fragment>
        ))}
      </dl>
    : null}
  </div>
)

// Settings > Price catalog: the source policy (both choices) and the catalog's state on this server.
export const PricingSourcePanel = () => {
  const source = usePricingSource()
  const status = usePricingStatus()
  const [draft, setDraft] = React.useState<PricingChoice | null>(null)
  const [busy, setBusy] = React.useState(false)
  const [error, setError] = React.useState<unknown>(null)
  const current = choiceOf(source.data)
  const selected = draft ?? current ?? 'sovereign'

  const save = async () => {
    setBusy(true)
    setError(null)
    try {
      await setPricingSource(selected)
      setDraft(null)
      notify.success('Pricing source saved')
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-4" data-testid="pricing-source-panel">
      {current === null && source.data ?
        <StatusLine className="text-sm">{PRICING_SOURCE_COPY.undecided}</StatusLine>
      : null}
      <PricingSourceChoice value={selected} onChange={setDraft} />
      {selected !== current ?
        <div className="flex items-center gap-3">
          <Button size="sm" variant="primary" onClick={() => void save()} loading={busy}>
            {current === null ? 'Choose this source' : 'Change the source'}
          </Button>
          {error ?
            <InlineError error={error} />
          : null}
        </div>
      : null}
      <QueryState query={status}>{data => <StatusFacts status={data} />}</QueryState>
    </div>
  )
}
