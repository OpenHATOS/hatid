-- Password and mandatory TOTP credentials (issue #26, P2a). One row per user holds the Argon2id PHC hash and the
-- sealed TOTP key together, so neither exists without the other. The table starts empty: no existing row changes.
--
-- Scope. Every row is keyed by tenant, and a composite foreign key ties the user to the same tenant. A user has at
-- most one pair. `last_totp_step` is the time step of the last accepted code, which blocks replay.
--
-- `user_factors` lists every usable factor of a user, one row per passkey and per pair. Factor checks read this view,
-- so the rule is written once and no query can miss the new kind.

CREATE TABLE password_credentials (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_id UUID NOT NULL,
    password_hash TEXT NOT NULL,
    sealed_totp_key BYTEA NOT NULL,
    last_totp_step BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    UNIQUE (tenant_id, user_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id)
);

CREATE VIEW user_factors AS
    SELECT tenant_id, user_id, id FROM passkeys
    UNION ALL SELECT tenant_id, user_id, id FROM password_credentials;
