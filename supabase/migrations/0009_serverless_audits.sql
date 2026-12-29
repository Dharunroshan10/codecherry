-- CodeCherry Migration 0009: Serverless Audit Persistence (Vercel + Express shared Postgres store)
-- RLS enabled with zero anon/authenticated policies so audit records are strictly server-only via pg.Pool.

CREATE TABLE IF NOT EXISTS serverless_audits (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  source_kind TEXT NOT NULL,
  source_label TEXT NOT NULL,
  score INTEGER NOT NULL DEFAULT 100,
  report_json JSONB NOT NULL,
  chunks_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_serverless_audits_user_created
  ON serverless_audits (user_id, created_at DESC);

ALTER TABLE serverless_audits ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE serverless_audits FROM anon, authenticated;
