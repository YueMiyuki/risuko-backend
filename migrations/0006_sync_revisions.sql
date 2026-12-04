ALTER TABLE settings ADD COLUMN rev INTEGER NOT NULL DEFAULT 1;

ALTER TABLE share_sessions ADD COLUMN resolved_at INTEGER;

DROP INDEX IF EXISTS idx_magic_link_used;
DROP INDEX IF EXISTS idx_magic_link_expires_at;
DROP INDEX IF EXISTS idx_magic_link_email;

CREATE INDEX IF NOT EXISTS idx_magic_link_created
  ON magic_link_tokens(created_at);
