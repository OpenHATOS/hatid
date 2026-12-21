-- Device authorization grant (issue #22, RFC 8628). One table of short-lived grants.
--
-- Scope. Every row is keyed by tenant. The device code and the user code are stored only as hashes:
-- the device code as a domain-separated SHA-256, the user code as a keyed HMAC (policy A1). No raw code
-- or token is stored. A grant is bound to its client, and to the approving user and session once approved.
--
-- Lifecycle. `pending` moves to `approved` or `denied` once. `approved` moves to `consumed` when the
-- token is issued. Expired and finished rows stay until purge, so polls still get the right RFC error.
--
-- Cascades. A deleted client or user takes its grants with it: a grant of a deleted client cannot issue,
-- and a deleted user's approval cannot issue.

CREATE TABLE device_grants (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    device_code_hash TEXT NOT NULL CHECK (length(device_code_hash) = 64),
    user_code_hash TEXT NOT NULL CHECK (length(user_code_hash) = 64),
    client_id TEXT NOT NULL,
    requested_scope TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'consumed')),
    interval_secs INTEGER NOT NULL CHECK (interval_secs BETWEEN 10 AND 120),
    next_poll_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT,
    approved_user_id TEXT,
    approved_session_public_id TEXT,
    approved_auth_time TEXT,
    approved_generation INTEGER,
    granted_scope TEXT,
    consumed_at TEXT,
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

-- Widen only the built-in CLI client, and only when its grants are exactly the old default. Any other
-- client, and a built-in an operator already changed, keeps its grants. No external default is widened.
UPDATE clients
SET grant_types_json = '["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:device_code"]'
WHERE id = 'hatid-cli'
  AND client_type = 'public'
  AND grant_types_json = '["authorization_code","refresh_token"]';
