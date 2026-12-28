-- Secondread Production API, Credit Ledger, Scan Cache & Idempotency Schema
-- PostgreSQL / Supabase Migration 0003

CREATE TABLE IF NOT EXISTS user_credits (
  user_id TEXT PRIMARY KEY,
  balance INT NOT NULL DEFAULT 0 CHECK (balance >= 0),
  reserved INT NOT NULL DEFAULT 0 CHECK (reserved >= 0),
  plan_tier TEXT NOT NULL DEFAULT 'free' CHECK (plan_tier IN ('free', 'paid', 'pro')),
  daily_ai_tokens_used INT NOT NULL DEFAULT 0,
  daily_ai_reset_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS credit_transactions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES user_credits(user_id) ON DELETE CASCADE,
  audit_id TEXT,
  tx_type TEXT NOT NULL CHECK (tx_type IN ('grant', 'reserve', 'consume', 'refund', 'chat_consume', 'chat_refund')),
  state TEXT NOT NULL CHECK (state IN ('RESERVED', 'CONSUMED', 'REFUNDED', 'GRANTED')),
  amount INT NOT NULL,
  external_payment_id TEXT UNIQUE,
  description TEXT NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_credit_tx_user ON credit_transactions (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_credit_tx_audit ON credit_transactions (audit_id);

CREATE TABLE IF NOT EXISTS scan_cache (
  cache_key TEXT PRIMARY KEY,
  audit_id TEXT NOT NULL,
  repo_id TEXT,
  commit_sha TEXT,
  report_json JSONB NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
  idem_key TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  audit_id TEXT NOT NULL,
  status_code INT NOT NULL,
  response_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audits (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN (
    'QUEUED', 'INGESTING', 'STATIC_SCAN', 'AST_INDEX', 'DAST_PROBE',
    'AI_TRIAGE', 'WAITING_FOR_CREDITS', 'COMPLETED', 'FAILED'
  )),
  priority_lane TEXT NOT NULL CHECK (priority_lane IN ('paid_rescan', 'paid_audit', 'free_preview')),
  mode TEXT NOT NULL CHECK (mode IN ('diff', 'full', 'url', 'archive')),
  credit_state TEXT NOT NULL CHECK (credit_state IN ('NONE', 'RESERVED', 'CONSUMED', 'REFUNDED')),
  credits_reserved INT NOT NULL DEFAULT 0,
  cache_hit BOOLEAN NOT NULL DEFAULT FALSE,
  parent_audit_id TEXT REFERENCES audits(id) ON DELETE SET NULL,
  repo_url TEXT,
  target_url TEXT,
  git_ref TEXT,
  base_sha TEXT,
  zip_upload_id TEXT,
  tokens_used INT NOT NULL DEFAULT 0,
  error_message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_audits_user_status ON audits (user_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_dlq (
  id TEXT PRIMARY KEY,
  audit_id TEXT NOT NULL,
  queue_name TEXT NOT NULL,
  job_id TEXT NOT NULL,
  attempts_made INT NOT NULL DEFAULT 0,
  error_message TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  replayed BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE user_credits ENABLE ROW LEVEL SECURITY;
ALTER TABLE credit_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE idempotency_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_dlq ENABLE ROW LEVEL SECURITY;
