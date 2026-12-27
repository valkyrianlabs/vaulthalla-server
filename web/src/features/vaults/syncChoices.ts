import type { ConflictPolicy, SyncStrategy } from '@/features/vaults/model'
import type { BudgetPreset } from '@/features/vaults/syncPolicy'

// What the sync fields offer, in words. Apart from syncPolicy.ts, which is in the first load of the pages with these fields.

export const PRESET_OPTIONS: { value: BudgetPreset; label: string; hint: string }[] = [
  { value: 'conservative', label: 'Conservative', hint: 'Small, cheap runs. 1 GiB download cap.' },
  { value: 'balanced', label: 'Balanced', hint: 'The default. 10 GiB download cap.' },
  { value: 'bulk', label: 'Bulk', hint: 'Large migrations. 100 GiB download cap.' },
  { value: 'unlimited', label: 'Unlimited', hint: 'No per-run request limits.' },
  { value: 'custom', label: 'Custom', hint: 'Set each limit yourself.' },
]

export const STRATEGY_OPTIONS: { value: SyncStrategy; label: string; hint: string }[] = [
  { value: 'hybrid', label: 'Hybrid', hint: 'You choose what is stored on disk and in the bucket, and what in the cloud only.' },
  { value: 'cache', label: 'Cache', hint: 'Fetch from the bucket on demand and keep a local cache.' },
  { value: 'sync', label: 'Sync', hint: 'Everything is on this server and in the bucket, and each follows the other.' },
  { value: 'mirror', label: 'Mirror', hint: 'Everything is on this server and in the bucket.' },
]

// A hybrid vault stores some files in the cloud only, so its bucket has to hold them encrypted. An existing vault becomes one
// where somebody sees what that means (sync/MakeHybrid), not by a choice in a form.
export const strategiesFor = (hybrid: boolean) => STRATEGY_OPTIONS.filter(o => hybrid || o.value !== 'hybrid')

// When a file changed on both sides since the last sync. Under Ask the file waits for a person (Sync Conflicts page or
// `vh sync resolve`) while everything else keeps syncing.
export const CONFLICT_OPTIONS: { value: ConflictPolicy; label: string; hint: string }[] = [
  { value: 'auto', label: 'Automatic', hint: 'Where a file changed here and in the bucket, the newer one wins.' },
  { value: 'keep_local', label: 'Keep local', hint: 'This server wins. A file that somebody changes or deletes in the bucket is put back. Choose it when only Vaulthalla should write there.' },
  { value: 'keep_remote', label: 'Keep remote', hint: 'The bucket wins. Choose it when another program fills it.' },
  { value: 'ask', label: 'Ask', hint: 'A file that changed on both sides waits for a decision on the Sync Conflicts page. Everything else keeps syncing.' },
]

// How often the bucket is listed, to notice what somebody changed there. '' is null: hourly up to 100,000 files, daily above.
export const LIST_CHOICES = [
  { value: '', label: 'Automatic' },
  { value: '900', label: 'Every 15 minutes' },
  { value: '3600', label: 'Every hour' },
  { value: '86400', label: 'Every day' },
  { value: '604800', label: 'Every week' },
  { value: '0', label: 'Only on request' },
]

export const INTERVAL_CHOICES = [
  { value: 60, label: 'Every minute' },
  { value: 300, label: 'Every 5 minutes' },
  { value: 600, label: 'Every 10 minutes' },
  { value: 900, label: 'Every 15 minutes' },
  { value: 1800, label: 'Every 30 minutes' },
  { value: 3600, label: 'Every hour' },
  { value: 21600, label: 'Every 6 hours' },
  { value: 86400, label: 'Every day' },
]
