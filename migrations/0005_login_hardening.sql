ALTER TABLE magic_link_tokens ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE magic_link_tokens ADD COLUMN challenge TEXT;
ALTER TABLE magic_link_tokens ADD COLUMN requester TEXT;

CREATE INDEX IF NOT EXISTS idx_magic_link_email_created
  ON magic_link_tokens(email, created_at);

CREATE INDEX IF NOT EXISTS idx_magic_link_requester_created
  ON magic_link_tokens(requester, created_at);

CREATE TABLE IF NOT EXISTS auth_handoffs (
  code TEXT PRIMARY KEY,
  challenge TEXT NOT NULL,
  user_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_auth_handoffs_expires_at
  ON auth_handoffs(expires_at);
