-- CodeCherry Migration 0006: 2-Layer Hybrid Architecture & Prompt Versioning

ALTER TABLE audit_runs
  ADD COLUMN IF NOT EXISTS plan_tier TEXT NOT NULL DEFAULT 'free',
  ADD COLUMN IF NOT EXISTS stage_1_findings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS stage_3_issues_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS prompt_versions_json JSONB;

CREATE INDEX IF NOT EXISTS idx_audit_runs_plan_tier
  ON audit_runs (plan_tier, created_at DESC);
