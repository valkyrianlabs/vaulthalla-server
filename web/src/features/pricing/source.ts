// The pricing source policy (#547): where this server may get storage prices from. The words for both choices follow
// the direction on server#547 (Full Sovereignty preselected); the server's ws commands are pricing.source.get / .set
// and pricing.status.

import { useWs, invalidate } from '@/lib/query'
import { api } from '@/lib/session'
import type { WsModels } from '@/util/generated/wsContract'

export type PricingSource = WsModels['PricingSource']
export type PricingSourceStatus = WsModels['PricingSourceStatus']
export type PricingChoice = 'sovereign' | 'cloud-fallback'

export const PRICING_SOURCE_COPY = {
  legend: 'Where may this server get storage prices from?',
  sovereign: 'Full Sovereignty',
  sovereignHint:
    'A designated server in your trusted network gets prices from the providers’ pages and shares them. No prices come from Vaulthalla Cloud, directly or through another server.',
  fallback: 'Sovereignty with Cloud Fallback',
  fallbackHint: 'As Full Sovereignty, and Vaulthalla Cloud’s signed price catalog is an additional source.',
  noBudgets: 'Choosing a source turns on no budget and no enforcement. Estimates are public list prices, not your invoice.',
  undecided: 'Not chosen yet: no prices are fetched and estimates say so.',
} as const

export const pricingChoiceOptions = () => [
  { value: 'sovereign' as const, title: PRICING_SOURCE_COPY.sovereign, hint: PRICING_SOURCE_COPY.sovereignHint },
  { value: 'cloud-fallback' as const, title: PRICING_SOURCE_COPY.fallback, hint: PRICING_SOURCE_COPY.fallbackHint },
]

export const choiceOf = (source: PricingSource | undefined): PricingChoice | null =>
  source?.policy === 'sovereign' ? 'sovereign'
  : source?.policy === 'sovereign_with_cloud_fallback' ? 'cloud-fallback'
  : null

export const usePricingSource = (enabled = true) =>
  useWs('pricing.source.get', null, { enabled, select: data => data.source })

export const usePricingStatus = (enabled = true) =>
  useWs('pricing.status', null, { enabled, select: data => data.status })

export const setPricingSource = async (policy: PricingChoice) => {
  const res = await api.send('pricing.source.set', { policy })
  await invalidate('pricing.source.get', 'pricing.status', 'settings.get')
  return res.source
}

// The plain line a status reads as.
export const statusLine = (status: PricingSourceStatus) => {
  if (status.state === 'current') return 'Prices are current.'
  return `${status.state === 'stale' ? 'Stale' : 'Unavailable'}: ${status.reason ?? 'no reason given'}.`
}
