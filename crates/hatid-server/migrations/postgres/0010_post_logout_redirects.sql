-- Post-logout redirect URIs (issue #16, RP-initiated logout). Each client gains the exact URIs its browser may be
-- returned to after logout, as a JSON array of strings. The default is an empty array, so every existing client
-- keeps no post-logout redirects until an administrator registers some. A writer from before this migration omits
-- the column and still inserts, and its row reads as an empty array. Matching is exact: no port wildcard applies.
ALTER TABLE clients ADD COLUMN post_logout_redirect_uris_json TEXT NOT NULL DEFAULT '[]';
