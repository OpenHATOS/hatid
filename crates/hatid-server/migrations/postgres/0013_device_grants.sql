-- Device authorization grant (issue #22, RFC 8628). One table of short-lived grants.
--
-- Scope, lifecycle and cascades are as in the SQLite migration of the same number: codes are stored only
-- as hashes (domain-separated SHA-256 for the device code, keyed HMAC for the user code), each grant is
-- bound to its client and, once approved, to the approving user and session. A deleted client or user
-- takes its grants with it.

CREATE TABLE device_grants (
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    device_code_hash TEXT NOT NULL CHECK (length(device_code_hash) = 64),
    user_code_hash TEXT NOT NULL CHECK (length(user_code_hash) = 64),
    client_id TEXT NOT NULL,
    requested_scope TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'consumed')),
    interval_secs INTEGER NOT NULL CHECK (interval_secs BETWEEN 10 AND 120),
    next_poll_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    approved_user_id UUID,
    approved_session_public_id UUID,
    approved_auth_time TIMESTAMPTZ,
    approved_generation BIGINT,
    granted_scope TEXT,
    consumed_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, device_code_hash),
    UNIQUE (tenant_id, user_code_hash),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, approved_user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE,
    CHECK (
        (state = 'pending' AND approved_user_id IS NULL AND granted_scope IS NULL AND decided_at IS NULL)
        OR (state = 'denied' AND approved_user_id IS NULL AND decided_at IS NOT NULL)
        OR (state IN ('approved', 'consumed') AND approved_user_id IS NOT NULL
            AND granted_scope IS NOT NULL AND decided_at IS NOT NULL)
    ),
    CHECK ((state = 'consumed') = (consumed_at IS NOT NULL)),
    CHECK (state NOT IN ('approved', 'consumed')
        OR (approved_session_public_id IS NOT NULL AND approved_auth_time IS NOT NULL
            AND approved_generation IS NOT NULL)),
    CHECK (state NOT IN ('pending', 'denied')
        OR (approved_session_public_id IS NULL AND approved_auth_time IS NULL
            AND approved_generation IS NULL))
);

CREATE INDEX device_grants_expiry ON device_grants (expires_at);
-- Cascade paths: a deleted client or user removes its grants through these indexes, not a scan.
CREATE INDEX device_grants_client ON device_grants (tenant_id, client_id);
CREATE INDEX device_grants_approver ON device_grants (tenant_id, approved_user_id);

-- Widen only the built-in CLI client, and only when its grants are exactly the old default.
UPDATE clients
SET grant_types_json = '["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:device_code"]'
WHERE id = 'hatid-cli'
  AND client_type = 'public'
  AND grant_types_json = '["authorization_code","refresh_token"]';
