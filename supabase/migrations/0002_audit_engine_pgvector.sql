-- Secondread Multi-Scale Auditing Engine Schema (PostgreSQL + pgvector)
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS audit_runs (
  id TEXT PRIMARY KEY,
  repo_id TEXT NOT NULL,
  commit_sha TEXT NOT NULL,
  base_sha TEXT,
  mode TEXT NOT NULL CHECK (mode IN ('diff', 'full', 'url', 'archive')),
  depth TEXT NOT NULL DEFAULT 'deep',
  status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed')),
  source_label TEXT NOT NULL,
  repo_url TEXT,
  target_url TEXT,
  files_scanned INT NOT NULL DEFAULT 0,
  lines_scanned INT NOT NULL DEFAULT 0,
  cache_hits INT NOT NULL DEFAULT 0,
  cache_misses INT NOT NULL DEFAULT 0,
  cache_hit_ratio DOUBLE PRECISION NOT NULL DEFAULT 0,
  is_partial BOOLEAN NOT NULL DEFAULT FALSE,
  skipped_breakdown JSONB NOT NULL DEFAULT '{}'::jsonb,
  score INT NOT NULL DEFAULT 100,
  verdict TEXT NOT NULL DEFAULT '',
  total_fix_usd INT NOT NULL DEFAULT 0,
  counts JSONB NOT NULL DEFAULT '{}'::jsonb,
  verification_summary JSONB,
  llm_telemetry JSONB,
  notes JSONB NOT NULL DEFAULT '[]'::jsonb,
  error_message TEXT,
  parent_audit_id TEXT REFERENCES audit_runs(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_audit_runs_repo_created
  ON audit_runs (repo_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_events (
  id BIGSERIAL PRIMARY KEY,
  audit_id TEXT NOT NULL REFERENCES audit_runs(id) ON DELETE CASCADE,
  seq INT NOT NULL,
  type TEXT NOT NULL,
  payload JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_events_audit_seq
  ON audit_events (audit_id, seq);

CREATE TABLE IF NOT EXISTS file_cache (
  sha256 TEXT PRIMARY KEY,
  language TEXT NOT NULL,
  symbols_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  edges_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  chunks_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  findings_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  lines_count INT NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS code_symbols (
  id TEXT PRIMARY KEY,
  repo_id TEXT NOT NULL,
  commit_sha TEXT NOT NULL,
  file_path TEXT NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  start_line INT NOT NULL,
  end_line INT NOT NULL,
  signature TEXT NOT NULL,
  is_route BOOLEAN NOT NULL DEFAULT FALSE,
  is_auth_middleware BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_code_symbols_scope
  ON code_symbols (repo_id, commit_sha, file_path);

CREATE TABLE IF NOT EXISTS code_edges (
  id BIGSERIAL PRIMARY KEY,
  repo_id TEXT NOT NULL,
  commit_sha TEXT NOT NULL,
  from_file TEXT NOT NULL,
  to_file TEXT NOT NULL,
  from_symbol TEXT,
  to_symbol TEXT,
  edge_kind TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_code_edges_scope
  ON code_edges (repo_id, commit_sha, from_file);
CREATE INDEX IF NOT EXISTS idx_code_edges_target
  ON code_edges (repo_id, commit_sha, to_file);

CREATE TABLE IF NOT EXISTS code_chunks (
  id TEXT PRIMARY KEY,
  repo_id TEXT NOT NULL,
  commit_sha TEXT NOT NULL,
  file_path TEXT NOT NULL,
  symbol_name TEXT,
  start_line INT NOT NULL,
  end_line INT NOT NULL,
  content TEXT NOT NULL,
  embedding vector(256),
  search_tsv tsvector GENERATED ALWAYS AS (to_tsvector('english', coalesce(file_path, '') || ' ' || coalesce(symbol_name, '') || ' ' || coalesce(content, ''))) STORED
);

CREATE INDEX IF NOT EXISTS idx_code_chunks_scope
  ON code_chunks (repo_id, commit_sha);
CREATE INDEX IF NOT EXISTS idx_code_chunks_tsv
  ON code_chunks USING GIN (search_tsv);
CREATE INDEX IF NOT EXISTS idx_code_chunks_vec
  ON code_chunks USING ivfflat (embedding vector_cosine_ops) WITH (lists = 100);

CREATE TABLE IF NOT EXISTS audit_findings (
  id TEXT PRIMARY KEY,
  audit_id TEXT NOT NULL REFERENCES audit_runs(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,
  rank_num INT NOT NULL,
  rule_id TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence DOUBLE PRECISION NOT NULL DEFAULT 0.8,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  file_path TEXT NOT NULL,
  line_num INT NOT NULL,
  symbol_name TEXT,
  snippet TEXT NOT NULL,
  evidence TEXT NOT NULL DEFAULT '',
  source_stage TEXT NOT NULL,
  verification_status TEXT NOT NULL DEFAULT 'NEW',
  fix_estimate_usd INT NOT NULL DEFAULT 0,
  fix_prompt TEXT NOT NULL,
  tool_prompts JSONB NOT NULL DEFAULT '{}'::jsonb,
  code_context JSONB NOT NULL DEFAULT '[]'::jsonb,
  correlated_static_file TEXT,
  correlated_symbol TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_findings_audit
  ON audit_findings (audit_id, rank_num);
CREATE INDEX IF NOT EXISTS idx_audit_findings_fingerprint
  ON audit_findings (fingerprint);

ALTER TABLE audit_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE file_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE code_symbols ENABLE ROW LEVEL SECURITY;
ALTER TABLE code_edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE code_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_findings ENABLE ROW LEVEL SECURITY;
