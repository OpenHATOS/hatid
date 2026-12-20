-- User lifecycle (issue #15). A user is enabled unless an administrator disables it. Rows that existed
-- before this migration are enabled, so an upgrade changes no account's sign-in.
--
-- The access generation is bumped by every disable. An access token carries the generation it was
-- issued under, so a token issued before a disable stays refused after the account is enabled again.
ALTER TABLE users ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1));
ALTER TABLE users ADD COLUMN access_generation INTEGER NOT NULL DEFAULT 0;
