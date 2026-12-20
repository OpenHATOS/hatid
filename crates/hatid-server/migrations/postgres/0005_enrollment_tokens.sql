-- One-time enrollment links for administrator-created users. A link is bound to one user, is stored
-- only as the hash of its token, expires, and is spent by the passkey it registers. Reissuing a link
-- revokes the earlier unspent ones. This table is for first passkey enrollment only; account reset
-- and additional credentials are a separate mechanism (issue #13).
CREATE TABLE enrollment_tokens (
    token_hash TEXT PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id)
);
CREATE INDEX idx_enrollment_tokens_user ON enrollment_tokens (tenant_id, user_id);
