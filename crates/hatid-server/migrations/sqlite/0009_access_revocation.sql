-- Access token revocation (issue #16, RFC 7009). Two bounded tombstone tables.
--
-- Neither table stores a raw token, a raw JTI or the internal refresh family ID. An access token's JTI is
-- kept as a domain-separated SHA-256 of it (`hatid:access-jti:v1:`), never the raw value. A family is named by
-- its grant reference: a domain-separated (`hatid:access-grant:v1:`) hash of the
-- internal family ID, fixed for the family's life, so every token of one family derives the same reference
-- and the legacy family IDs (which embed a token hash) never leave the store.
--
-- Scope. Every row is keyed by tenant, user and client, and a token of one owner, client or tenant matches
-- no row of another. The user reference cascades: a deleted user's subject is gone, and user IDs are never
-- reused. The client is NOT a foreign key. An access JWT for a deleted client stays valid until it expires
-- under the bearer policy, so deleting the client must not discard a live explicit revocation. The client ID
-- is validated under the client's credential lock when a row is written, and the row stays until it expires.
--
-- Expiry. Every row expires no later than the access token lifetime after the revocation. That lifetime is
-- the access token TTL shared with the OIDC issuer, and the validator has no leeway. An access token from a
-- revoked family was minted at or before the revocation, so it is dead by then. A JTI row expires at the
-- token's own expiry, capped the same way. Expired rows are never read, and cleanup deletes them in bounded
-- batches.

CREATE TABLE access_token_revocations (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    user_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    jti_hash TEXT NOT NULL CHECK (length(jti_hash) = 64),
    expires_at TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, user_id, client_id, jti_hash),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX access_token_revocations_expiry ON access_token_revocations (expires_at);

CREATE TABLE grant_revocations (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    user_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    grant_ref TEXT NOT NULL CHECK (length(grant_ref) = 64),
    expires_at TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, user_id, client_id, grant_ref),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX grant_revocations_expiry ON grant_revocations (expires_at);
