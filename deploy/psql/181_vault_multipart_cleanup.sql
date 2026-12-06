ALTER TABLE vault_recovery_policy
    ADD COLUMN IF NOT EXISTS abort_incomplete_multipart_days INTEGER NOT NULL DEFAULT 7
        CHECK (abort_incomplete_multipart_days BETWEEN 0 AND 365);
