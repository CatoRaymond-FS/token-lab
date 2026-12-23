CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS auth_tokens (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      UUID NOT NULL,
  purpose      TEXT NOT NULL CHECK (purpose IN ('password-reset', 'magic-link')),
  token_hash   CHAR(64) NOT NULL,
  expires_at   TIMESTAMPTZ NOT NULL,
  used_at      TIMESTAMPTZ NULL,
  revoked_at   TIMESTAMPTZ NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_auth_tokens_hash
  ON auth_tokens (token_hash);

CREATE INDEX IF NOT EXISTS idx_auth_tokens_active_lookup
  ON auth_tokens (user_id, purpose, created_at DESC)
  WHERE used_at IS NULL AND revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_auth_tokens_expiry
  ON auth_tokens (expires_at)
  WHERE used_at IS NULL AND revoked_at IS NULL;
