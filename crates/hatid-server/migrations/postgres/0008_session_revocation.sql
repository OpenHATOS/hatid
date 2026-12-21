-- Session revocation (issue #16). The SQLite migration of the same number carries the full rationale.
--
-- A session gets a random public identifier that never changes. Its revocation is a tombstone: revoked_at
-- marks an explicit end, and expiry is not revocation. Grant rows record the session they were issued for
-- in session_public_id. The composite foreign key keeps that link within the grant's own tenant and user.
-- Rows written before this migration stay NULL.
--
-- public_id has no default. A binary from before this migration cannot insert a session, because its
-- insert omits the column and NOT NULL rejects it. Grant inserts that omit session_public_id still succeed.

ALTER TABLE sessions ADD COLUMN public_id UUID;
ALTER TABLE sessions ADD COLUMN revoked_at TIMESTAMPTZ;

UPDATE sessions SET public_id = gen_random_uuid();

ALTER TABLE sessions ALTER COLUMN public_id SET NOT NULL;
ALTER TABLE sessions ADD CONSTRAINT sessions_tenant_public_id_key UNIQUE (tenant_id, public_id);
ALTER TABLE sessions ADD CONSTRAINT sessions_owner_public_id_key UNIQUE (tenant_id, user_id, public_id);

ALTER TABLE auth_codes ADD COLUMN session_public_id UUID;
ALTER TABLE auth_codes ADD CONSTRAINT auth_codes_session_fkey
    FOREIGN KEY (tenant_id, user_id, session_public_id)
    REFERENCES sessions (tenant_id, user_id, public_id);

ALTER TABLE refresh_tokens ADD COLUMN session_public_id UUID;
ALTER TABLE refresh_tokens ADD CONSTRAINT refresh_tokens_session_fkey
    FOREIGN KEY (tenant_id, user_id, session_public_id)
    REFERENCES sessions (tenant_id, user_id, public_id);

CREATE INDEX idx_auth_codes_session ON auth_codes (tenant_id, user_id, session_public_id);
CREATE INDEX idx_refresh_tokens_session ON refresh_tokens (tenant_id, user_id, session_public_id);
