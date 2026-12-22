-- Signing key lifecycle (issue #25). Existing keys keep their bytes. NULL activate_at reads as created_at, and
-- NULL sealed_public_jwk is filled by the store on first use.
ALTER TABLE signing_keys ADD COLUMN activate_at TIMESTAMPTZ;
ALTER TABLE signing_keys ADD COLUMN sealed_public_jwk BYTEA;

-- Close duplicate open keys before the unique index exists. The newest open key of each tenant and algorithm stays
-- open. Each older one ends at its successor's creation time.
WITH successors AS (
    SELECT kid, LEAD(created_at) OVER (PARTITION BY tenant_id, alg ORDER BY created_at, kid) AS successor_created_at
    FROM signing_keys WHERE retired_at IS NULL
)
UPDATE signing_keys
SET retired_at = successors.successor_created_at
FROM successors
WHERE signing_keys.kid = successors.kid AND successors.successor_created_at IS NOT NULL;

CREATE UNIQUE INDEX signing_keys_one_open ON signing_keys (tenant_id, alg) WHERE retired_at IS NULL;

-- Clients default to ES256. RS256 is opt-in, for ID tokens only.
ALTER TABLE clients ADD COLUMN id_token_signed_response_alg TEXT NOT NULL DEFAULT 'ES256'
    CHECK (id_token_signed_response_alg IN ('ES256', 'RS256'));
