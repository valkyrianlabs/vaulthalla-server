-- A price budget policy no longer says whether it requires a verified price catalog (#565). Since #559 and #560 every
-- catalog the server prices from is strictly verified, and every policy refuses an estimate from an unverified one, so
-- require_verified_catalog (migration 093; CLI --no-require-verified-catalog) no longer did anything. The column goes.
--
-- Idempotent and safe on upgraded installs: only the column is dropped. Every policy keeps its scope, mode, currency,
-- limits, stale-catalog settings and ledger; a policy that had the option turned off is now strict like every other,
-- which is what the server already enforced.

ALTER TABLE s3_price_budget_policy
    DROP COLUMN IF EXISTS require_verified_catalog;
