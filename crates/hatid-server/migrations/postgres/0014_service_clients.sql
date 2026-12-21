ALTER TABLE clients ADD COLUMN target_client_id TEXT;

-- The JTI is stored as a domain-separated SHA-256 hash. Client IDs deliberately
-- have no foreign key: deleting a client must not remove an unexpired revocation.
CREATE TABLE service_token_revocations (
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    client_id TEXT NOT NULL,
    jti_hash TEXT NOT NULL CHECK (char_length(jti_hash) = 64),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, client_id, jti_hash)
);

CREATE INDEX service_token_revocations_expiry ON service_token_revocations (expires_at);
