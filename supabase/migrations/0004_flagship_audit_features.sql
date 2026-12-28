-- Secondread Migration 0004: Flagship Code-Audit Features
-- 1. Whole-Codebase Blast Radius & Merge Risk Score
-- 2. Visual Architecture Mermaid Diagram & Semantic Stacks
-- 3. "Dismiss & Learn" Team Memory + Repo Rules (AGENTS.md / CLAUDE.md / .auditrules.yaml)
-- 4. Zero-AI-Cost "AI Slop" & Entrypoint Reachability Filter

ALTER TABLE audit_runs
  ADD COLUMN IF NOT EXISTS merge_risk_score INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS blast_radius_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS architecture_mermaid TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS repo_rules_loaded JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS suppressed_count INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS unreachable_filtered_count INT NOT NULL DEFAULT 0;

ALTER TABLE audit_findings
  ADD COLUMN IF NOT EXISTS blast_radius_count INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS blast_radius_files JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS finding_risk_score INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS semantic_stack TEXT NOT NULL DEFAULT '3. API Routes & Backend',
  ADD COLUMN IF NOT EXISTS reachability TEXT NOT NULL DEFAULT 'INTERNAL_REACHABLE',
  ADD COLUMN IF NOT EXISTS entry_points JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS is_ai_slop BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS suppression_hash TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS dismissed_rules (
  id TEXT PRIMARY KEY,
  repo_id TEXT NOT NULL,
  suppression_hash TEXT NOT NULL,
  file_path TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  symbol_signature TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL,
  dismissed_by TEXT NOT NULL DEFAULT 'owner',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (repo_id, suppression_hash)
);

CREATE INDEX IF NOT EXISTS idx_dismissed_rules_repo
  ON dismissed_rules (repo_id, suppression_hash);

ALTER TABLE dismissed_rules ENABLE ROW LEVEL SECURITY;
