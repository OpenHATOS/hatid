-- Access token revocation (issue #16, RFC 7009). The SQLite migration of the same number carries the full
-- rationale. JTIs are stored as domain-separated SHA-256 hashes (`hatid:access-jti:v1:`), families by a
-- domain-separated grant reference (`hatid:access-grant:v1:`). The user
-- reference cascades. The client is deliberately not a foreign key: deleting a client must not discard a live
-- revocation, because its access tokens stay valid until they expire. Every row expires within the access
-- token lifetime.

CREATE TABLE access_token_revocations (
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_id UUID NOT NULL,
    client_id TEXT NOT NULL,
    jti_hash TEXT NOT NULL CHECK (char_length(jti_hash) = 64),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, user_id, client_id, jti_hash),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX access_token_revocations_expiry ON access_token_revocations (expires_at);

CREATE TABLE grant_revocations (
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_id UUID NOT NULL,
    client_id TEXT NOT NULL,
    grant_ref TEXT NOT NULL CHECK (char_length(grant_ref) = 64),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, user_id, client_id, grant_ref),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX grant_revocations_expiry ON grant_revocations (expires_at);
