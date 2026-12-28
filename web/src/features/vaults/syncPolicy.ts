import type { ConflictPolicy, S3RequestBudget, SyncPolicy, SyncStrategy } from '@/features/vaults/model'

// S3 sync policy: strategy, conflicts, interval and the per-run request guardrails. The presets are the same numbers
// the console has always offered; `custom` keeps whatever the person typed.

export type BudgetPreset = 'conservative' | 'balanced' | 'bulk' | 'unlimited' | 'custom'
type FixedPreset = Exclude<BudgetPreset, 'custom'>

const GB = 1e9

export const BUDGET_PRESETS: Record<FixedPreset, S3RequestBudget> = {
  conservative: {
    list_requests: 10,
    head_requests: 100,
    get_requests: 100,
    put_requests: 100,
    copy_requests: 20,
    delete_requests: 100,
    downloaded_bytes: GB,
  },
  balanced: {
    list_requests: 100,
    head_requests: 1000,
    get_requests: 1000,
    put_requests: 1000,
    copy_requests: 100,
    delete_requests: 1000,
    downloaded_bytes: 10 * GB,
  },
  bulk: {
    list_requests: 1000,
    head_requests: 10000,
    get_requests: 10000,
    put_requests: 10000,
    copy_requests: 1000,
    delete_requests: 10000,
    downloaded_bytes: 100 * GB,
  },
  unlimited: {
    list_requests: null,
    head_requests: null,
    get_requests: null,
    put_requests: null,
    copy_requests: null,
    delete_requests: null,
    downloaded_bytes: null,
  },
}

export const BUDGET_FIELDS: { key: keyof S3RequestBudget; label: string; bytes?: boolean }[] = [
  { key: 'list_requests', label: 'LIST requests' },
  { key: 'head_requests', label: 'HEAD requests' },
  { key: 'get_requests', label: 'GET requests' },
  { key: 'put_requests', label: 'PUT requests' },
  { key: 'copy_requests', label: 'COPY requests' },
  { key: 'delete_requests', label: 'DELETE requests' },
  { key: 'downloaded_bytes', label: 'Downloads', bytes: true },
]

// Only a bucket that holds the files under their own names can be changed by hand. A hybrid vault never has one.
export const hasConflictPolicy = (strategy: string) => strategy !== 'hybrid'

export const DEFAULT_INTERVAL_SECONDS = 300
export const DEFAULT_INDEX_AGE_SECONDS = 24 * 60 * 60

export const normalizeBudget = (budget?: Partial<S3RequestBudget> | null): S3RequestBudget => ({
  list_requests: budget?.list_requests ?? null,
  head_requests: budget?.head_requests ?? null,
  get_requests: budget?.get_requests ?? null,
  put_requests: budget?.put_requests ?? null,
  copy_requests: budget?.copy_requests ?? null,
  delete_requests: budget?.delete_requests ?? null,
  downloaded_bytes: budget?.downloaded_bytes ?? null,
})

// The download caps were 1, 10 and 100 GiB before sizes counted in 1000. A vault that has one keeps it, to the byte, until
// somebody chooses a preset again, and is still on that preset.
const BEFORE = 1024 ** 3 / GB

export const presetFor = (budget: S3RequestBudget): BudgetPreset => {
  for (const preset of ['conservative', 'balanced', 'bulk', 'unlimited'] as const) {
    const cap = BUDGET_PRESETS[preset].downloaded_bytes
    if (
      BUDGET_FIELDS.every(({ key }) => key === 'downloaded_bytes' || (budget[key] ?? null) === BUDGET_PRESETS[preset][key]) &&
      (budget.downloaded_bytes === cap || (cap !== null && budget.downloaded_bytes === Math.round(cap * BEFORE)))
    )
      return preset
  }
  return 'custom'
}

// "10m 0s", "1h", "90", 90 → seconds. Unparseable input falls back to the default interval.
export const parseIntervalSeconds = (value: unknown): number => {
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) return Math.round(value)
  if (typeof value !== 'string') return DEFAULT_INTERVAL_SECONDS
  const trimmed = value.trim()
  if (/^\d+$/.test(trimmed)) return Number(trimmed) || DEFAULT_INTERVAL_SECONDS
  const seconds = [...trimmed.matchAll(/(\d+)\s*([dhms])/gi)].reduce((sum, [, amount, unit]) => {
    const n = Number(amount)
    switch (unit.toLowerCase()) {
      case 'd':
        return sum + n * 86400
      case 'h':
        return sum + n * 3600
      case 'm':
        return sum + n * 60
      default:
        return sum + n
    }
  }, 0)
  return seconds > 0 ? seconds : DEFAULT_INTERVAL_SECONDS
}

export interface SyncFormValues {
  strategy: SyncStrategy
  conflict_policy: ConflictPolicy
  interval_seconds: number
  enabled: boolean
  preset: BudgetPreset
  budget: Record<keyof S3RequestBudget, string>
  // Empty = no age limit.
  max_remote_index_age_seconds: string
  list_every_seconds: string
}

const toText = (value: number | null) => (value === null ? '' : String(value))

export const syncFormDefaults = (sync?: Partial<SyncPolicy> | null): SyncFormValues => {
  const budget = sync?.s3_request_budget ? normalizeBudget(sync.s3_request_budget) : BUDGET_PRESETS.balanced
  return {
    strategy: sync?.strategy ?? 'hybrid',
    conflict_policy: sync?.conflict_policy ?? 'auto',
    interval_seconds: parseIntervalSeconds(sync?.interval ?? DEFAULT_INTERVAL_SECONDS),
    enabled: sync?.enabled ?? true,
    preset: presetFor(budget),
    budget: Object.fromEntries(BUDGET_FIELDS.map(({ key }) => [key, toText(budget[key])])) as SyncFormValues['budget'],
    max_remote_index_age_seconds:
      sync && sync.max_remote_index_age_seconds === null ? '' : String(sync?.max_remote_index_age_seconds ?? DEFAULT_INDEX_AGE_SECONDS),
    list_every_seconds: toText(sync?.list_every_seconds ?? null),
  }
}

const nullableCount = (text: string): number | null => {
  const trimmed = text.trim()
  if (!trimmed) return null
  const n = Number(trimmed)
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : null
}

// Choosing a preset fills in its numbers (SyncPolicyFields).
export const budgetFromForm = (values: Pick<SyncFormValues, 'budget'>): S3RequestBudget =>
  Object.fromEntries(BUDGET_FIELDS.map(({ key }) => [key, nullableCount(values.budget[key])])) as unknown as S3RequestBudget

// The ws `sync` object. Built field by field; never a spread of what the server sent. `readable`: the bucket holds the files
// under their own names.
export const syncPayload = (values: SyncFormValues, readable: boolean) => ({
  strategy: values.strategy,
  ...(readable && hasConflictPolicy(values.strategy) ?
    { conflict_policy: values.conflict_policy, list_every_seconds: nullableCount(values.list_every_seconds) }
  : {}),
  interval: Math.max(1, Math.round(values.interval_seconds || DEFAULT_INTERVAL_SECONDS)),
  enabled: values.enabled,
  s3_request_budget: budgetFromForm(values),
  max_remote_index_age_seconds: nullableCount(values.max_remote_index_age_seconds),
})

