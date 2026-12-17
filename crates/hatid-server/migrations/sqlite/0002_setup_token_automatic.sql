-- Distinguishes automatic startup setup tokens from deliberate recovery tokens. Existing rows
-- count as automatic, the more restrictive kind.
ALTER TABLE setup_tokens ADD COLUMN automatic INTEGER NOT NULL DEFAULT 1;
