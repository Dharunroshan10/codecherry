-- CodeCherry Migration 0010: User Activity Audit Trail in Supabase Postgres
-- Strictly server-only (RLS enabled, zero anon/authenticated grants) + security_invoker view for Supabase Table Editor.

CREATE TABLE IF NOT EXISTS user_activity (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  is_authenticated BOOLEAN NOT NULL DEFAULT FALSE,
  event_type TEXT NOT NULL,
  source_kind TEXT,
  target_label TEXT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  ip_address TEXT,
  user_agent TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_activity_user_created
  ON user_activity (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_user_activity_event_created
  ON user_activity (event_type, created_at DESC);

CREATE OR REPLACE VIEW user_activity_feed
WITH (security_invoker = true) AS
SELECT
  a.id,
  a.created_at,
  COALESCE(u.email, 'guest:' || LEFT(a.user_id, 8)) AS user_or_guest,
  u.name AS user_name,
  a.is_authenticated,
  a.event_type,
  a.source_kind,
  a.target_label,
  a.metadata,
  a.ip_address
FROM user_activity a
LEFT JOIN "user" u ON u.id = a.user_id
ORDER BY a.created_at DESC;

ALTER TABLE user_activity ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE user_activity FROM anon, authenticated;
REVOKE ALL ON TABLE user_activity_feed FROM anon, authenticated;
