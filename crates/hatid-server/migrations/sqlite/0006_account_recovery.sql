-- Account recovery (issue #13). Enrollment links gain a purpose: `enroll` is a user's first passkey
-- (issue #12), `reset` is an administrator-issued recovery link that replaces every passkey the user
-- has. Each purpose is accepted only by its own store operations. Rows written before this migration
-- are first-enrollment links, so the default names their purpose.
ALTER TABLE enrollment_tokens ADD COLUMN purpose TEXT NOT NULL DEFAULT 'enroll'
    CHECK (purpose IN ('enroll', 'reset'));
