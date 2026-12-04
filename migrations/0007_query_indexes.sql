DROP INDEX IF EXISTS idx_magic_link_email_code_used_expires;

CREATE INDEX IF NOT EXISTS idx_magic_link_challenge_active
  ON magic_link_tokens(challenge) WHERE used = 0;

CREATE INDEX IF NOT EXISTS idx_auth_handoffs_challenge
  ON auth_handoffs(challenge);

CREATE INDEX IF NOT EXISTS idx_share_sessions_resolved_at
  ON share_sessions(resolved_at) WHERE resolved_at IS NOT NULL;
