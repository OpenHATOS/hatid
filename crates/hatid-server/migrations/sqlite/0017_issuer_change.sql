-- Issuer change (issue #27, P0). Both columns start NULL and nothing is backfilled. A NULL issuer_epoch means the
-- tenant has never changed issuer, so its tokens carry no epoch header. A NULL passkeys_retired_at means the user
-- has not lost passkeys to an issuer change. The epoch is a canonical UUID string, 36 characters.
ALTER TABLE tenants ADD COLUMN issuer_epoch TEXT CHECK (issuer_epoch IS NULL OR length(issuer_epoch) = 36);
ALTER TABLE users ADD COLUMN passkeys_retired_at TEXT;
