-- CodeCherry Migration 0007: Strict Server-Side RLS, IDOR Protection & Credit/Payment Revocation

ALTER TABLE audit_runs
  ADD COLUMN IF NOT EXISTS user_id TEXT NOT NULL DEFAULT '';

ALTER TABLE dismissed_rules
  ADD COLUMN IF NOT EXISTS user_id TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_audit_runs_user_created
  ON audit_runs (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS issues (
  id TEXT PRIMARY KEY,
  audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  rank INT NOT NULL,
  severity TEXT NOT NULL,
  confidence DOUBLE PRECISION NOT NULL DEFAULT 0.8,
  verified_by TEXT NOT NULL DEFAULT 'static_rule',
  title TEXT NOT NULL,
  plain_english_risk TEXT NOT NULL,
  location TEXT NOT NULL,
  blast_radius_files JSONB NOT NULL DEFAULT '[]'::jsonb,
  evidence_proof TEXT NOT NULL DEFAULT '',
  fix_prompt TEXT NOT NULL,
  verification_check TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'UNRESOLVED',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS chat_messages (
  id TEXT PRIMARY KEY,
  audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
  content TEXT NOT NULL,
  citations JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS payments (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES user_credits(user_id) ON DELETE CASCADE,
  external_payment_id TEXT NOT NULL UNIQUE,
  provider TEXT NOT NULL DEFAULT 'stripe',
  amount_cents INT NOT NULL DEFAULT 0,
  credits_granted INT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'succeeded',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enable RLS across all user tables
ALTER TABLE audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE issues ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE chat_messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_credits ENABLE ROW LEVEL SECURITY;
ALTER TABLE credit_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE payments ENABLE ROW LEVEL SECURITY;
ALTER TABLE dismissed_rules ENABLE ROW LEVEL SECURITY;

-- Strict SELECT-only owner policies (auth.uid() = user_id)
DO $$
BEGIN
  DROP POLICY IF EXISTS audits_owner_select ON audits;
  CREATE POLICY audits_owner_select ON audits
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);

  DROP POLICY IF EXISTS audit_runs_owner_select ON audit_runs;
  CREATE POLICY audit_runs_owner_select ON audit_runs
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);

  DROP POLICY IF EXISTS issues_owner_select ON issues;
  CREATE POLICY issues_owner_select ON issues
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);

  DROP POLICY IF EXISTS audit_findings_owner_select ON audit_findings;
  CREATE POLICY audit_findings_owner_select ON audit_findings
    FOR SELECT TO authenticated USING (
      EXISTS (
        SELECT 1 FROM audit_runs r
        WHERE r.id = audit_findings.audit_id AND r.user_id = auth.uid()::text
      )
    );

  DROP POLICY IF EXISTS chat_messages_owner_select ON chat_messages;
  CREATE POLICY chat_messages_owner_select ON chat_messages
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);

  DROP POLICY IF EXISTS user_credits_owner_select ON user_credits;
  CREATE POLICY user_credits_owner_select ON user_credits
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);

  DROP POLICY IF EXISTS credit_tx_owner_select ON credit_transactions;
  CREATE POLICY credit_tx_owner_select ON credit_transactions
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);

  DROP POLICY IF EXISTS payments_owner_select ON payments;
  CREATE POLICY payments_owner_select ON payments
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);

  DROP POLICY IF EXISTS dismissed_rules_owner_select ON dismissed_rules;
  CREATE POLICY dismissed_rules_owner_select ON dismissed_rules
    FOR SELECT TO authenticated USING (auth.uid()::text = user_id);
END $$;

-- Strictly revoke direct client mutations on financial & credit tables (service_role only)
REVOKE INSERT, UPDATE, DELETE ON user_credits FROM anon, authenticated;
REVOKE INSERT, UPDATE, DELETE ON credit_transactions FROM anon, authenticated;
REVOKE INSERT, UPDATE, DELETE ON payments FROM anon, authenticated;
