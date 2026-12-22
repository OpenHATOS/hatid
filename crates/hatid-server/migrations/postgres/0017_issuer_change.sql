-- Issuer change (issue #27, P0). Both columns start NULL and nothing is backfilled. A NULL issuer_epoch means the
-- tenant has never changed issuer, so its tokens carry no epoch header. A NULL passkeys_retired_at means the user
-- has not lost passkeys to an issuer change.
ALTER TABLE tenants ADD COLUMN issuer_epoch UUID;
ALTER TABLE users ADD COLUMN passkeys_retired_at TIMESTAMPTZ;
