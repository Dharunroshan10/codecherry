-- Secondread Migration 0005: GitHub App installations & PR audit runs

CREATE TABLE IF NOT EXISTS github_installations (
  id TEXT PRIMARY KEY,
  installation_id BIGINT NOT NULL UNIQUE,
  account_login TEXT NOT NULL,
  account_type TEXT NOT NULL CHECK (account_type IN ('User', 'Organization')),
  user_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS pr_audit_runs (
  id TEXT PRIMARY KEY,
  installation_id BIGINT NOT NULL REFERENCES github_installations(installation_id) ON DELETE CASCADE,
  repo_full_name TEXT NOT NULL,
  pr_number INT NOT NULL,
  head_sha TEXT NOT NULL,
  base_sha TEXT,
  status TEXT NOT NULL CHECK (status IN ('queued', 'scanning', 'completed', 'failed')),
  risk_score INT NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  summary_comment_id BIGINT,
  check_run_id BIGINT,
  findings_count INT NOT NULL DEFAULT 0,
  blast_radius_count INT NOT NULL DEFAULT 0,
  report_json JSONB,
  error_message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  -- Duplicate webhook deliveries can never trigger double scans / double billing
  UNIQUE (repo_full_name, pr_number, head_sha)
);

CREATE INDEX IF NOT EXISTS idx_pr_audit_runs_pr
  ON pr_audit_runs (repo_full_name, pr_number, created_at DESC);

CREATE TABLE IF NOT EXISTS pr_inline_comments (
  repo_full_name TEXT NOT NULL,
  pr_number INT NOT NULL,
  fingerprint TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (repo_full_name, pr_number, fingerprint)
);

ALTER TABLE github_installations ENABLE ROW LEVEL SECURITY;
ALTER TABLE pr_audit_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE pr_inline_comments ENABLE ROW LEVEL SECURITY;
