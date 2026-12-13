-- A policy-approved API link keeps its provenance until a person compares a fresh upgrade code.
ALTER TABLE peer DROP CONSTRAINT IF EXISTS peer_compared_by_check;
ALTER TABLE peer ADD CONSTRAINT peer_compared_by_check
    CHECK (compared_by IN ('person', 'desktop') OR (compared_by = 'price_policy' AND api_only));
-- Existing consents covered one intermediary and human review only. Automatic grants start empty.
ALTER TABLE peer ADD COLUMN IF NOT EXISTS price_pair_permissions smallint NOT NULL DEFAULT 0
    CHECK (price_pair_permissions BETWEEN 0 AND 7);
ALTER TABLE peer ADD COLUMN IF NOT EXISTS price_pair_radius smallint NOT NULL DEFAULT 3
    CHECK (price_pair_radius BETWEEN 0 AND 16);
