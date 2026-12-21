-- Session revocation (issue #16).
--
-- A session gets an opaque public identifier, separate from its cookie hash. It is random, never derived
-- from the cookie or its hash, and it never changes. Existing cookies keep working because id_hash stays
-- the lookup key.
--
-- Revocation is a tombstone: revoked_at marks an explicit end. Expiry is not revocation. A session that
-- has expired but was never revoked keeps its linked grants, and per-session revocation still acts on it.
-- Sessions are no longer deleted, so the grant foreign keys below never dangle.
--
-- auth_codes and refresh_tokens get session_public_id: the session the grant was issued for. The store
-- sets it inside the transaction (from the validated session at issue, from the spent code on redeem, and
-- from the rotated parent on rotate). Callers cannot supply it. The composite foreign key on
-- (tenant_id, user_id, session_public_id) makes a grant point only at a session of its own user and
-- tenant. Rows written before this migration stay NULL: they are not guessed onto a session.
--
-- Binaries from before this migration. Their session inserts omit public_id, which then stays '' and
-- the triggers below reject the insert, the same way migration 0004 handles refresh families. Their
-- grant inserts omit session_public_id and store NULL, which is allowed. Their reset and disable still
-- delete sessions; a session that a new grant references is then refused by the foreign key, so that
-- mutation fails and rolls back rather than orphaning the grant.
--
-- Rolling deployment. While old and new binaries run together, a grant written by an old binary is
-- unlinked. A single-session revocation does not end an unlinked grant; only a user-wide revocation,
-- disable, reset, or expiry does. Downgrading to a binary from before this migration is unsupported, and
-- so is serving old binaries against a database that new binaries have already linked.

ALTER TABLE sessions ADD COLUMN public_id TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN revoked_at TEXT;

-- Backfill a random UUID version 4 for each legacy session. The subquery refers to the session row, so
-- it is evaluated once per row and every row gets its own random value.
UPDATE sessions SET public_id = (
    SELECT substr(h, 1, 8) || '-' || substr(h, 9, 4) || '-4' || substr(h, 14, 3) || '-'
        || substr('89ab', 1 + (random() & 3), 1) || substr(h, 18, 3) || '-' || substr(h, 21, 12)
    FROM (SELECT lower(hex(randomblob(16))) AS h WHERE sessions.id_hash IS NOT NULL)
);

CREATE UNIQUE INDEX sessions_tenant_public_id ON sessions (tenant_id, public_id);
CREATE UNIQUE INDEX sessions_owner_public_id ON sessions (tenant_id, user_id, public_id);

-- A session must carry its public ID, and the ID never changes.
CREATE TRIGGER sessions_public_id_required_insert
BEFORE INSERT ON sessions
WHEN NEW.public_id = ''
BEGIN
    SELECT RAISE(ABORT, 'sessions.public_id is required');
END;

CREATE TRIGGER sessions_public_id_required_update
BEFORE UPDATE OF public_id ON sessions
WHEN NEW.public_id IS NOT OLD.public_id
BEGIN
    SELECT RAISE(ABORT, 'sessions.public_id is immutable');
END;

-- Rebuild auth_codes to add the composite link. Nothing references auth_codes, so the rebuild is safe.
CREATE TABLE auth_codes_new (
    code_hash TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    nonce TEXT,
    code_challenge TEXT,
    auth_time TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    session_public_id TEXT,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id),
    FOREIGN KEY (tenant_id, user_id, session_public_id)
        REFERENCES sessions (tenant_id, user_id, public_id)
);

INSERT INTO auth_codes_new (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce,
    code_challenge, auth_time, expires_at, used_at)
SELECT code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce,
    code_challenge, auth_time, expires_at, used_at
FROM auth_codes;

DROP TABLE auth_codes;
ALTER TABLE auth_codes_new RENAME TO auth_codes;

-- Rebuild refresh_tokens the same way. The family columns and triggers from migration 0004 are kept.
CREATE TABLE refresh_tokens_new (
    token_hash TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    auth_time TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    family_id TEXT NOT NULL DEFAULT '',
    rotated_at TEXT,
    session_public_id TEXT,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id),
    FOREIGN KEY (tenant_id, client_id) REFERENCES clients (tenant_id, id),
    FOREIGN KEY (tenant_id, user_id, session_public_id)
        REFERENCES sessions (tenant_id, user_id, public_id)
);

INSERT INTO refresh_tokens_new (token_hash, tenant_id, client_id, user_id, scope, auth_time,
    expires_at, revoked_at, family_id, rotated_at)
SELECT token_hash, tenant_id, client_id, user_id, scope, auth_time,
    expires_at, revoked_at, family_id, rotated_at
FROM refresh_tokens;

DROP TABLE refresh_tokens;
ALTER TABLE refresh_tokens_new RENAME TO refresh_tokens;

CREATE INDEX idx_refresh_tokens_family ON refresh_tokens (tenant_id, family_id);
CREATE INDEX idx_refresh_tokens_session ON refresh_tokens (tenant_id, user_id, session_public_id);
CREATE INDEX idx_auth_codes_session ON auth_codes (tenant_id, user_id, session_public_id);

CREATE TRIGGER refresh_tokens_family_required_insert
BEFORE INSERT ON refresh_tokens
WHEN NEW.family_id = ''
BEGIN
    SELECT RAISE(ABORT, 'refresh_tokens.family_id is required');
END;

CREATE TRIGGER refresh_tokens_family_required_update
BEFORE UPDATE OF family_id ON refresh_tokens
WHEN NEW.family_id = ''
BEGIN
    SELECT RAISE(ABORT, 'refresh_tokens.family_id is required');
END;
