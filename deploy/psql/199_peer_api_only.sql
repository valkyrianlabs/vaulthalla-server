-- Existing links keep their negotiated rights. Introductions require a separate per-link opt-in.
ALTER TABLE peer ADD COLUMN IF NOT EXISTS api_only boolean NOT NULL DEFAULT false;
ALTER TABLE peer ADD COLUMN IF NOT EXISTS introduction_address text;
