-- Serves the bounded cleanup of expired WebAuthn ceremonies: it filters by tenant and expiry.
CREATE INDEX IF NOT EXISTS idx_ceremonies_tenant_expires
    ON webauthn_ceremonies (tenant_id, expires_at);
