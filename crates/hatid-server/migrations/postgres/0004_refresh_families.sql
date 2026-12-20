-- Refresh-token families. Every token rotated from one grant shares a family_id, so replaying a
-- rotated token can revoke every current token in its family. New tokens get a fresh UUID family
-- when they are issued and inherit their parent's family when they are rotated.
--
-- Rows written before this migration have no recorded lineage. They are grouped conservatively:
-- every legacy row with the same tenant, client, user, scope and auth time shares one family. The
-- group is the exact tuple: the grouping and the join compare each column, never a concatenated
-- string, so separators inside a client ID or scope cannot merge two groups. The family ID is
-- 'legacy:' followed by the smallest token hash in the group, which is unique because token hashes
-- are unique. A replay of a legacy token then revokes all current legacy tokens of that sign-in.
-- That can also revoke a sibling chain from the same sign-in, which is deliberate: it fails closed
-- rather than leaving a replayed legacy chain uncontained.
--
-- rotated_at records that a token was rotated away. A replay requires it, so a token revoked some
-- other way never triggers family revocation. No code path revoked a token any other way before this
-- migration, so every legacy row with revoked_at is marked rotated.
--
-- A binary from before this migration cannot be run against the migrated database: it inserts rows
-- without family_id, and those rows would fall back to the empty default.
ALTER TABLE refresh_tokens ADD COLUMN family_id TEXT NOT NULL DEFAULT '';
ALTER TABLE refresh_tokens ADD COLUMN rotated_at TIMESTAMPTZ;

UPDATE refresh_tokens SET rotated_at = revoked_at WHERE revoked_at IS NOT NULL;

-- One pass: the groups are computed once, grouped by the exact tuple, and joined back. The work is
-- linear in the number of rows, not a per-row scan of the table.
UPDATE refresh_tokens
SET family_id = 'legacy:' || groups.first_hash
FROM (
    SELECT tenant_id, client_id, user_id, scope, auth_time, min(token_hash) AS first_hash
    FROM refresh_tokens
    GROUP BY tenant_id, client_id, user_id, scope, auth_time
) AS groups
WHERE groups.tenant_id = refresh_tokens.tenant_id
  AND groups.client_id = refresh_tokens.client_id
  AND groups.user_id = refresh_tokens.user_id
  AND groups.scope = refresh_tokens.scope
  AND groups.auth_time = refresh_tokens.auth_time;
ALTER TABLE refresh_tokens ALTER COLUMN family_id DROP DEFAULT;

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens (tenant_id, family_id);
