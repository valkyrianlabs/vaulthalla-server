// The pricing source policy (#547): where this server may get storage prices from. The words for both choices follow
// the direction on server#547 (Full Sovereignty preselected); the server's ws commands are pricing.source.get / .set
// and pricing.status.

import { useWs, invalidate } from '@/lib/query'
import { api } from '@/lib/session'
import type { WsModels } from '@/util/generated/wsContract'

export type PricingSource = WsModels['PricingSource']
export type PricingSourceStatus = WsModels['PricingSourceStatus']
export type PricingManagedBot = WsModels['PricingManagedBot']
export type PricingChoice = 'sovereign' | 'cloud-fallback'

export const PRICING_SOURCE_COPY = {
  legend: 'Where may this server get storage prices from?',
  sovereign: 'Full Sovereignty',
  sovereignHint:
    'This server can run its own price bot or use an independent publisher you trust. A healthy linked publisher can let the local bot wait on standby. No prices come from Vaulthalla Cloud, directly or through another server.',
  fallback: 'Sovereignty with Cloud Fallback',
  fallbackHint:
    'This also permits the hosted catalog when independent prices are unavailable. Linked sources are tried before an HTTP fallback.',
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

const BOT_STATE: Record<PricingManagedBot['state'], string> = {
  not_installed: 'not installed',
  not_needed: 'not running (nothing needs prices)',
  standby: 'on standby',
  starting: 'starting',
  running: 'running',
  backing_off: 'stopped, restarting',
  refused: 'cannot run',
}

// The plain line this server's own price bot reads as (unknown parts are left out, never guessed).
export const managedBotLine = (bot: PricingManagedBot) => {
  const version = bot.version ? ` ${bot.version}` : ''
  const reason = bot.reason ? `: ${bot.reason}` : ''
  return `This server’s price bot${version}: ${BOT_STATE[bot.state]}${reason}.`
}
