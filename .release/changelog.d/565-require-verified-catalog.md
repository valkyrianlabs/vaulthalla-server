- Remove the price budget option require_verified_catalog, which no longer did anything since every catalog is
  verified: `--no-require-verified-catalog` on `vh pricing budget set-global|set-provider|set-vault` and
  `vh s3-gateway budget set-key|set-key-vault`, the Verified column of `vh pricing budget list`, the ws request field
  on pricing.budget.policy.upsert and s3.gateway.budget.policy.upsert, the PriceBudgetPolicy model field and the web
  console switch (#565).
- Drop s3_price_budget_policy.require_verified_catalog (migration 191); every policy keeps its other settings (#565).
- Refuse an estimate from an unverified catalog under every budget policy, with no per-policy opt-out (#565).
- Breaking ws change within protocol 1: clients must not require require_verified_catalog in PriceBudgetPolicy (#565).
