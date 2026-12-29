import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  AuditEventPayload,
  AuditReport,
  CodeChunk,
  CodeEdge,
  CodeSymbol,
  DismissedRuleRecord,
  NormalizedFinding,
} from '../types.ts';

export interface FileCacheRecord {
  sha256: string;
  language: string;
  linesCount: number;
  symbols: Omit<CodeSymbol, 'repoId' | 'commitSha'>[];
  edges: Omit<CodeEdge, 'repoId' | 'commitSha'>[];
  chunks: Array<Omit<CodeChunk, 'repoId' | 'commitSha'>>;
  findings: Omit<NormalizedFinding, 'rank' | 'verificationStatus'>[];
}

export class AuditDatabase {
  public readonly db: DatabaseSync;
  public readonly dbPath: string;

  constructor(customPath?: string) {
    const defaultDir = path.resolve(process.cwd(), '.codecherry-data');
    if (!customPath) {
      fs.mkdirSync(defaultDir, { recursive: true });
    }
    this.dbPath = customPath ?? path.join(defaultDir, 'audit-engine.sqlite');
    if (this.dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(this.dbPath);
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS audit_runs (
        id TEXT PRIMARY KEY,
        repo_id TEXT NOT NULL,
        commit_sha TEXT NOT NULL,
        base_sha TEXT,
        mode TEXT NOT NULL,
        depth TEXT NOT NULL,
        status TEXT NOT NULL,
        source_label TEXT NOT NULL,
        repo_url TEXT,
        target_url TEXT,
        files_scanned INTEGER NOT NULL DEFAULT 0,
        lines_scanned INTEGER NOT NULL DEFAULT 0,
        cache_hits INTEGER NOT NULL DEFAULT 0,
        cache_misses INTEGER NOT NULL DEFAULT 0,
        cache_hit_ratio REAL NOT NULL DEFAULT 0,
        is_partial INTEGER NOT NULL DEFAULT 0,
        skipped_breakdown TEXT NOT NULL DEFAULT '{}',
        score INTEGER NOT NULL DEFAULT 100,
        verdict TEXT NOT NULL DEFAULT '',
        total_fix_usd INTEGER NOT NULL DEFAULT 0,
        counts TEXT NOT NULL DEFAULT '{}',
        verification_summary TEXT,
        llm_telemetry TEXT,
        notes TEXT NOT NULL DEFAULT '[]',
        symbols_count INTEGER NOT NULL DEFAULT 0,
        edges_count INTEGER NOT NULL DEFAULT 0,
        chunks_count INTEGER NOT NULL DEFAULT 0,
        parent_audit_id TEXT,
        error_message TEXT,
        job_payload TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_audit_runs_repo_created
        ON audit_runs (repo_id, created_at DESC);

      CREATE TABLE IF NOT EXISTS audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        audit_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        type TEXT NOT NULL,
        payload TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_audit_events_audit_seq
        ON audit_events (audit_id, seq);

      CREATE TABLE IF NOT EXISTS file_cache (
        sha256 TEXT PRIMARY KEY,
        language TEXT NOT NULL,
        lines_count INTEGER NOT NULL,
        symbols_json TEXT NOT NULL,
        edges_json TEXT NOT NULL,
        chunks_json TEXT NOT NULL,
        findings_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS code_symbols (
        id TEXT PRIMARY KEY,
        repo_id TEXT NOT NULL,
        commit_sha TEXT NOT NULL,
        file_path TEXT NOT NULL,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        start_line INTEGER NOT NULL,
        end_line INTEGER NOT NULL,
        signature TEXT NOT NULL,
        is_route INTEGER NOT NULL DEFAULT 0,
        is_auth_middleware INTEGER NOT NULL DEFAULT 0
      );

      CREATE INDEX IF NOT EXISTS idx_code_symbols_scope
        ON code_symbols (repo_id, commit_sha, file_path);

      CREATE TABLE IF NOT EXISTS code_edges (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        repo_id TEXT NOT NULL,
        commit_sha TEXT NOT NULL,
        from_file TEXT NOT NULL,
        to_file TEXT NOT NULL,
        from_symbol TEXT,
        to_symbol TEXT,
        edge_kind TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_code_edges_from
        ON code_edges (repo_id, commit_sha, from_file);
      CREATE INDEX IF NOT EXISTS idx_code_edges_to
        ON code_edges (repo_id, commit_sha, to_file);

      CREATE TABLE IF NOT EXISTS code_chunks (
        id TEXT PRIMARY KEY,
        repo_id TEXT NOT NULL,
        commit_sha TEXT NOT NULL,
        file_path TEXT NOT NULL,
        symbol_name TEXT,
        start_line INTEGER NOT NULL,
        end_line INTEGER NOT NULL,
        content TEXT NOT NULL,
        embedding_json TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_code_chunks_scope
        ON code_chunks (repo_id, commit_sha);

      CREATE TABLE IF NOT EXISTS audit_findings (
        id TEXT PRIMARY KEY,
        audit_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        rank_num INTEGER NOT NULL,
        rule_id TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence REAL NOT NULL,
        category TEXT NOT NULL,
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        file_path TEXT NOT NULL,
        line_num INTEGER NOT NULL,
        symbol_name TEXT,
        snippet TEXT NOT NULL,
        evidence TEXT NOT NULL,
        source_stage TEXT NOT NULL,
        verification_status TEXT NOT NULL,
        fix_estimate_usd INTEGER NOT NULL,
        fix_prompt TEXT NOT NULL,
        tool_prompts_json TEXT NOT NULL,
        code_context_json TEXT NOT NULL,
        correlated_static_file TEXT,
        correlated_symbol TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_audit_findings_audit
        ON audit_findings (audit_id, rank_num);
      CREATE INDEX IF NOT EXISTS idx_audit_findings_fp
        ON audit_findings (fingerprint);

      CREATE TABLE IF NOT EXISTS osv_cache (
        cache_key TEXT PRIMARY KEY,
        response_json TEXT NOT NULL,
        fetched_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS dismissed_rules (
        id TEXT PRIMARY KEY,
        repo_id TEXT NOT NULL,
        suppression_hash TEXT NOT NULL,
        file_path TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        symbol_signature TEXT NOT NULL DEFAULT '',
        reason TEXT NOT NULL,
        dismissed_by TEXT NOT NULL DEFAULT 'owner',
        created_at TEXT NOT NULL,
        UNIQUE (repo_id, suppression_hash)
      );
      CREATE INDEX IF NOT EXISTS idx_dismissed_repo_hash
        ON dismissed_rules (repo_id, suppression_hash);
    `);

    // Safe additive column migrations for existing .sqlite databases
    const additiveColumns = [
      "ALTER TABLE audit_runs ADD COLUMN merge_risk_score INTEGER NOT NULL DEFAULT 0",
      "ALTER TABLE audit_runs ADD COLUMN blast_radius_summary TEXT",
      "ALTER TABLE audit_runs ADD COLUMN architecture_mermaid TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE audit_runs ADD COLUMN repo_rules_loaded TEXT NOT NULL DEFAULT '[]'",
      "ALTER TABLE audit_runs ADD COLUMN suppressed_count INTEGER NOT NULL DEFAULT 0",
      "ALTER TABLE audit_runs ADD COLUMN unreachable_filtered_count INTEGER NOT NULL DEFAULT 0",
      "ALTER TABLE audit_findings ADD COLUMN blast_radius_count INTEGER NOT NULL DEFAULT 0",
      "ALTER TABLE audit_findings ADD COLUMN blast_radius_files_json TEXT NOT NULL DEFAULT '[]'",
      "ALTER TABLE audit_findings ADD COLUMN finding_risk_score INTEGER NOT NULL DEFAULT 0",
      "ALTER TABLE audit_findings ADD COLUMN semantic_stack TEXT NOT NULL DEFAULT '3. API Routes & Backend'",
      "ALTER TABLE audit_findings ADD COLUMN reachability TEXT NOT NULL DEFAULT 'INTERNAL_REACHABLE'",
      "ALTER TABLE audit_findings ADD COLUMN entry_points_json TEXT NOT NULL DEFAULT '[]'",
      "ALTER TABLE audit_findings ADD COLUMN is_ai_slop INTEGER NOT NULL DEFAULT 0",
      "ALTER TABLE audit_findings ADD COLUMN suppression_hash TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE audit_findings ADD COLUMN symbol_signature TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE audit_runs ADD COLUMN plan_tier TEXT NOT NULL DEFAULT 'free'",
      "ALTER TABLE audit_runs ADD COLUMN stage_1_findings_json TEXT NOT NULL DEFAULT '[]'",
      "ALTER TABLE audit_runs ADD COLUMN stage_3_issues_json TEXT NOT NULL DEFAULT '[]'",
      "ALTER TABLE audit_runs ADD COLUMN prompt_versions_json TEXT",
      "ALTER TABLE audit_runs ADD COLUMN user_id TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE dismissed_rules ADD COLUMN user_id TEXT NOT NULL DEFAULT ''",
    ];
    for (const sql of additiveColumns) {
      try {
        this.db.exec(sql);
      } catch {
        // Column already exists
      }
    }
    try {
      this.db.exec('CREATE INDEX IF NOT EXISTS idx_audit_runs_user_created ON audit_runs (user_id, created_at DESC)');
    } catch {
      // ignore if index exists
    }
  }

  insertRun(report: AuditReport, jobPayload?: unknown): void {
    const stmt = this.db.prepare(`
      INSERT INTO audit_runs (
        id, user_id, repo_id, commit_sha, base_sha, mode, depth, status, source_label,
        repo_url, target_url, files_scanned, lines_scanned, cache_hits, cache_misses,
        cache_hit_ratio, is_partial, skipped_breakdown, score, verdict, total_fix_usd,
        counts, verification_summary, llm_telemetry, notes, plan_tier, symbols_count, edges_count,
        chunks_count, parent_audit_id, error_message, job_payload, created_at, updated_at, completed_at
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?, ?
      )
    `);
    stmt.run(
      report.id,
      report.userId ?? '',
      report.repoId,
      report.commitSha,
      report.baseSha ?? null,
      report.mode,
      report.depth,
      report.status,
      report.sourceLabel,
      report.repoUrl ?? null,
      report.targetUrl ?? null,
      report.filesScanned,
      report.linesScanned,
      report.cacheHits,
      report.cacheMisses,
      report.cacheHitRatio,
      report.isPartial ? 1 : 0,
      JSON.stringify(report.skippedBreakdown),
      report.score,
      report.verdict,
      report.totalFixUsd,
      JSON.stringify(report.counts),
      report.verificationSummary ? JSON.stringify(report.verificationSummary) : null,
      report.llmTelemetry ? JSON.stringify(report.llmTelemetry) : null,
      JSON.stringify(report.notes),
      report.planTier ?? 'free',
      report.symbolsCount,
      report.edgesCount,
      report.chunksCount,
      report.parentAuditId ?? null,
      report.errorMessage ?? null,
      jobPayload ? JSON.stringify(jobPayload) : null,
      report.createdAt,
      report.updatedAt,
      report.completedAt ?? null,
    );
  }

  updateRun(report: AuditReport): void {
    const stmt = this.db.prepare(`
      UPDATE audit_runs SET
        repo_id = ?, commit_sha = ?, base_sha = ?, mode = ?, status = ?, source_label = ?,
        files_scanned = ?, lines_scanned = ?, cache_hits = ?, cache_misses = ?, cache_hit_ratio = ?,
        is_partial = ?, skipped_breakdown = ?, score = ?, merge_risk_score = ?, blast_radius_summary = ?,
        architecture_mermaid = ?, repo_rules_loaded = ?, suppressed_count = ?, unreachable_filtered_count = ?,
        verdict = ?, total_fix_usd = ?, counts = ?, verification_summary = ?, llm_telemetry = ?, notes = ?,
        plan_tier = ?, stage_1_findings_json = ?, stage_3_issues_json = ?, prompt_versions_json = ?,
        symbols_count = ?, edges_count = ?, chunks_count = ?, error_message = ?,
        updated_at = ?, completed_at = ?
      WHERE id = ?
    `);
    stmt.run(
      report.repoId,
      report.commitSha,
      report.baseSha ?? null,
      report.mode,
      report.status,
      report.sourceLabel,
      report.filesScanned,
      report.linesScanned,
      report.cacheHits,
      report.cacheMisses,
      report.cacheHitRatio,
      report.isPartial ? 1 : 0,
      JSON.stringify(report.skippedBreakdown),
      report.score,
      report.mergeRiskScore ?? 0,
      report.blastRadiusSummary ? JSON.stringify(report.blastRadiusSummary) : null,
      report.architectureMermaid ?? '',
      JSON.stringify(report.repoRulesLoaded ?? []),
      report.suppressedCount ?? 0,
      report.unreachableFilteredCount ?? 0,
      report.verdict,
      report.totalFixUsd,
      JSON.stringify(report.counts),
      report.verificationSummary ? JSON.stringify(report.verificationSummary) : null,
      report.llmTelemetry ? JSON.stringify(report.llmTelemetry) : null,
      JSON.stringify(report.notes),
      report.planTier ?? 'free',
      JSON.stringify(report.stage1FindingsJson ?? []),
      JSON.stringify(report.stage3ReviewedIssues ?? []),
      report.promptVersions ? JSON.stringify(report.promptVersions) : null,
      report.symbolsCount,
      report.edgesCount,
      report.chunksCount,
      report.errorMessage ?? null,
      report.updatedAt,
      report.completedAt ?? null,
      report.id,
    );
  }

  getJobPayload(auditId: string): unknown | null {
    const row = this.db
      .prepare('SELECT job_payload FROM audit_runs WHERE id = ?')
      .get(auditId) as { job_payload?: string | null } | undefined;
    if (!row?.job_payload) return null;
    try {
      return JSON.parse(row.job_payload);
    } catch {
      return null;
    }
  }

  appendEvent(event: AuditEventPayload): void {
    this.db
      .prepare(
        'INSERT INTO audit_events (audit_id, seq, type, payload, created_at) VALUES (?, ?, ?, ?, ?)',
      )
      .run(event.auditId, event.seq, event.type, JSON.stringify(event), event.timestamp);
  }

  getEvents(auditId: string, sinceSeq = 0): AuditEventPayload[] {
    const rows = this.db
      .prepare('SELECT payload FROM audit_events WHERE audit_id = ? AND seq > ? ORDER BY seq ASC')
      .all(auditId, sinceSeq) as Array<{ payload: string }>;
    return rows.map((r) => JSON.parse(r.payload) as AuditEventPayload);
  }

  saveFindings(auditId: string, findings: NormalizedFinding[]): void {
    this.db.prepare('DELETE FROM audit_findings WHERE audit_id = ?').run(auditId);
    const stmt = this.db.prepare(`
      INSERT INTO audit_findings (
        id, audit_id, fingerprint, rank_num, rule_id, severity, confidence, category,
        title, summary, file_path, line_num, symbol_name, symbol_signature, snippet, evidence,
        source_stage, verification_status, fix_estimate_usd, fix_prompt,
        tool_prompts_json, code_context_json, correlated_static_file, correlated_symbol,
        blast_radius_count, blast_radius_files_json, finding_risk_score, semantic_stack,
        reachability, entry_points_json, is_ai_slop, suppression_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const f of findings) {
      stmt.run(
        `${auditId}:${f.id}`,
        auditId,
        f.fingerprint,
        f.rank,
        f.ruleId,
        f.severity,
        f.confidence,
        f.category,
        f.title,
        f.summary,
        f.file,
        f.line,
        f.symbol ?? null,
        f.symbolSignature ?? '',
        f.snippet,
        f.evidence,
        f.sourceStage,
        f.verificationStatus,
        f.fixEstimateUsd,
        f.fixPrompt,
        JSON.stringify(f.toolPrompts),
        JSON.stringify(f.codeContext),
        f.correlatedStaticFile ?? null,
        f.correlatedSymbol ?? null,
        f.blastRadiusCount ?? 0,
        JSON.stringify(f.blastRadiusFiles ?? []),
        f.findingRiskScore ?? 0,
        f.semanticStack ?? '3. API Routes & Backend',
        f.reachability ?? 'INTERNAL_REACHABLE',
        JSON.stringify(f.entryPoints ?? []),
        f.isAiSlop ? 1 : 0,
        f.suppressionHash ?? '',
      );
    }
  }

  getFindings(auditId: string): NormalizedFinding[] {
    const rows = this.db
      .prepare('SELECT * FROM audit_findings WHERE audit_id = ? ORDER BY rank_num ASC')
      .all(auditId) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id).replace(`${auditId}:`, ''),
      fingerprint: String(r.fingerprint),
      suppressionHash: r.suppression_hash ? String(r.suppression_hash) : undefined,
      rank: Number(r.rank_num),
      ruleId: String(r.rule_id),
      severity: String(r.severity) as NormalizedFinding['severity'],
      confidence: Number(r.confidence),
      category: String(r.category),
      title: String(r.title),
      summary: String(r.summary),
      file: String(r.file_path),
      line: Number(r.line_num),
      symbol: r.symbol_name ? String(r.symbol_name) : undefined,
      symbolSignature: r.symbol_signature ? String(r.symbol_signature) : undefined,
      snippet: String(r.snippet),
      evidence: String(r.evidence),
      sourceStage: String(r.source_stage) as NormalizedFinding['sourceStage'],
      verificationStatus: String(r.verification_status) as NormalizedFinding['verificationStatus'],
      fixEstimateUsd: Number(r.fix_estimate_usd),
      fixPrompt: String(r.fix_prompt),
      toolPrompts: JSON.parse(String(r.tool_prompts_json)),
      codeContext: JSON.parse(String(r.code_context_json)),
      correlatedStaticFile: r.correlated_static_file ? String(r.correlated_static_file) : undefined,
      correlatedSymbol: r.correlated_symbol ? String(r.correlated_symbol) : undefined,
      blastRadiusCount: Number(r.blast_radius_count ?? 0),
      blastRadiusFiles: r.blast_radius_files_json ? JSON.parse(String(r.blast_radius_files_json)) : [],
      findingRiskScore: Number(r.finding_risk_score ?? 0),
      semanticStack: (r.semantic_stack ? String(r.semantic_stack) : '3. API Routes & Backend') as NormalizedFinding['semanticStack'],
      reachability: (r.reachability ? String(r.reachability) : 'INTERNAL_REACHABLE') as NormalizedFinding['reachability'],
      entryPoints: r.entry_points_json ? JSON.parse(String(r.entry_points_json)) : [],
      isAiSlop: Boolean(r.is_ai_slop),
    }));
  }

  dismissFindingAndLearn(params: {
    auditId: string;
    findingId: string;
    reason: string;
    dismissedBy: string;
  }): { dismissed: DismissedRuleRecord; updatedReport: AuditReport } | null {
    const report = this.getReportForUser(params.auditId, params.dismissedBy);
    if (!report) return null;
    const target = report.findings.find((f) => f.id === params.findingId);
    if (!target) return null;

    const hash = target.suppressionHash || target.fingerprint;
    const now = new Date().toISOString();
    const record: DismissedRuleRecord = {
      id: `dsm-${crypto.randomUUID().slice(0, 12)}`,
      repoId: report.repoId,
      suppressionHash: hash,
      filePath: target.file,
      ruleId: target.ruleId,
      symbolSignature: target.symbolSignature || target.symbol || '',
      reason: params.reason.trim() || 'Dismissed by team',
      dismissedBy: params.dismissedBy,
      createdAt: now,
    };

    this.db
      .prepare(`
        INSERT OR REPLACE INTO dismissed_rules (
          id, user_id, repo_id, suppression_hash, file_path, rule_id, symbol_signature, reason, dismissed_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        record.id,
        params.dismissedBy,
        record.repoId,
        record.suppressionHash,
        record.filePath,
        record.ruleId,
        record.symbolSignature,
        record.reason,
        record.dismissedBy,
        record.createdAt,
      );

    // Remove dismissed finding from active audit & recompute rank/counts/score
    const remaining = report.findings
      .filter((f) => f.id !== params.findingId)
      .map((f, idx) => ({ ...f, rank: idx + 1 }));

    const counts: AuditReport['counts'] = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    let penalty = 0;
    let totalFixUsd = 0;
    for (const f of remaining) {
      counts[f.severity]++;
      totalFixUsd += f.fixEstimateUsd;
      penalty += f.severity === 'CRITICAL' ? 22 : f.severity === 'HIGH' ? 11 : f.severity === 'MEDIUM' ? 5 : 2;
    }

    const updatedReport: AuditReport = {
      ...report,
      findings: remaining,
      counts,
      totalFixUsd,
      score: Math.max(8, Math.min(100, 100 - penalty)),
      suppressedCount: (report.suppressedCount ?? 0) + 1,
      updatedAt: now,
    };

    this.saveFindings(params.auditId, remaining);
    this.updateRun(updatedReport);
    return { dismissed: record, updatedReport };
  }

  getDismissedHashesForRepo(repoId: string): Map<string, DismissedRuleRecord> {
    const rows = this.db
      .prepare('SELECT * FROM dismissed_rules WHERE repo_id = ? ORDER BY created_at DESC')
      .all(repoId) as Array<Record<string, unknown>>;
    const map = new Map<string, DismissedRuleRecord>();
    for (const r of rows) {
      const rec: DismissedRuleRecord = {
        id: String(r.id),
        repoId: String(r.repo_id),
        suppressionHash: String(r.suppression_hash),
        filePath: String(r.file_path),
        ruleId: String(r.rule_id),
        symbolSignature: String(r.symbol_signature),
        reason: String(r.reason),
        dismissedBy: String(r.dismissed_by),
        createdAt: String(r.created_at),
      };
      map.set(rec.suppressionHash, rec);
    }
    return map;
  }

  listDismissedRules(repoId?: string): DismissedRuleRecord[] {
    const rows = repoId
      ? (this.db
          .prepare('SELECT * FROM dismissed_rules WHERE repo_id = ? ORDER BY created_at DESC')
          .all(repoId) as Array<Record<string, unknown>>)
      : (this.db
          .prepare('SELECT * FROM dismissed_rules ORDER BY created_at DESC LIMIT 100')
          .all() as Array<Record<string, unknown>>);
    return rows.map((r) => ({
      id: String(r.id),
      repoId: String(r.repo_id),
      suppressionHash: String(r.suppression_hash),
      filePath: String(r.file_path),
      ruleId: String(r.rule_id),
      symbolSignature: String(r.symbol_signature),
      reason: String(r.reason),
      dismissedBy: String(r.dismissed_by),
      createdAt: String(r.created_at),
    }));
  }

  deleteDismissedRule(id: string): boolean {
    const res = this.db.prepare('DELETE FROM dismissed_rules WHERE id = ?').run(id);
    return Number(res.changes ?? 0) > 0;
  }

  listDismissedRulesForUser(userId: string, repoId?: string): DismissedRuleRecord[] {
    const rows = repoId
      ? (this.db
          .prepare('SELECT * FROM dismissed_rules WHERE (user_id = ? OR dismissed_by = ?) AND repo_id = ? ORDER BY created_at DESC')
          .all(userId, userId, repoId) as Array<Record<string, unknown>>)
      : (this.db
          .prepare('SELECT * FROM dismissed_rules WHERE (user_id = ? OR dismissed_by = ?) ORDER BY created_at DESC LIMIT 100')
          .all(userId, userId) as Array<Record<string, unknown>>);
    return rows.map((r) => ({
      id: String(r.id),
      repoId: String(r.repo_id),
      suppressionHash: String(r.suppression_hash),
      filePath: String(r.file_path),
      ruleId: String(r.rule_id),
      symbolSignature: String(r.symbol_signature),
      reason: String(r.reason),
      dismissedBy: String(r.dismissed_by),
      createdAt: String(r.created_at),
    }));
  }

  deleteDismissedRuleForUser(id: string, userId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM dismissed_rules WHERE id = ? AND (user_id = ? OR dismissed_by = ?)')
      .run(id, userId, userId);
    return Number(res.changes ?? 0) > 0;
  }

  getReport(auditId: string): AuditReport | null {
    const row = this.db
      .prepare('SELECT * FROM audit_runs WHERE id = ?')
      .get(auditId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return this.mapRunRow(row, this.getFindings(auditId));
  }

  getReportForUser(auditId: string, userId: string): AuditReport | null {
    const row = this.db
      .prepare('SELECT * FROM audit_runs WHERE id = ? AND user_id = ?')
      .get(auditId, userId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return this.mapRunRow(row, this.getFindings(auditId));
  }

  listReports(limit = 30): AuditReport[] {
    const rows = this.db
      .prepare('SELECT * FROM audit_runs ORDER BY created_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((row) => this.mapRunRow(row, this.getFindings(String(row.id))));
  }

  listReportsForUser(userId: string, limit = 30): AuditReport[] {
    const rows = this.db
      .prepare('SELECT * FROM audit_runs WHERE user_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(userId, limit) as Array<Record<string, unknown>>;
    return rows.map((row) => this.mapRunRow(row, this.getFindings(String(row.id))));
  }

  getLatestCompletedForRepo(repoId: string, excludeAuditId?: string): AuditReport | null {
    const row = excludeAuditId
      ? (this.db
          .prepare(
            "SELECT * FROM audit_runs WHERE repo_id = ? AND id != ? AND status IN ('completed', 'partial') ORDER BY created_at DESC LIMIT 1",
          )
          .get(repoId, excludeAuditId) as Record<string, unknown> | undefined)
      : (this.db
          .prepare(
            "SELECT * FROM audit_runs WHERE repo_id = ? AND status IN ('completed', 'partial') ORDER BY created_at DESC LIMIT 1",
          )
          .get(repoId) as Record<string, unknown> | undefined);
    if (!row) return null;
    return this.mapRunRow(row, this.getFindings(String(row.id)));
  }

  getAncestorFixedFingerprints(repoId: string): Set<string> {
    const rows = this.db
      .prepare(
        "SELECT verification_summary FROM audit_runs WHERE repo_id = ? AND verification_summary IS NOT NULL",
      )
      .all(repoId) as Array<{ verification_summary: string }>;
    const set = new Set<string>();
    for (const r of rows) {
      try {
        const parsed = JSON.parse(r.verification_summary) as { verifiedFixedFingerprints?: string[] };
        for (const fp of parsed.verifiedFixedFingerprints ?? []) set.add(fp);
      } catch {
        // ignore malformed
      }
    }
    return set;
  }

  private mapRunRow(row: Record<string, unknown>, findings: NormalizedFinding[]): AuditReport {
    return {
      id: String(row.id),
      userId: row.user_id ? String(row.user_id) : '',
      repoId: String(row.repo_id),
      commitSha: String(row.commit_sha),
      baseSha: row.base_sha ? String(row.base_sha) : null,
      mode: String(row.mode) as AuditReport['mode'],
      depth: String(row.depth) as AuditReport['depth'],
      status: String(row.status) as AuditReport['status'],
      sourceLabel: String(row.source_label),
      repoUrl: row.repo_url ? String(row.repo_url) : null,
      targetUrl: row.target_url ? String(row.target_url) : null,
      filesScanned: Number(row.files_scanned),
      linesScanned: Number(row.lines_scanned),
      cacheHits: Number(row.cache_hits),
      cacheMisses: Number(row.cache_misses),
      cacheHitRatio: Number(row.cache_hit_ratio),
      isPartial: Boolean(row.is_partial),
      skippedBreakdown: JSON.parse(String(row.skipped_breakdown)),
      score: Number(row.score),
      mergeRiskScore: Number(row.merge_risk_score ?? 0),
      blastRadiusSummary: row.blast_radius_summary ? JSON.parse(String(row.blast_radius_summary)) : null,
      architectureMermaid: row.architecture_mermaid ? String(row.architecture_mermaid) : '',
      repoRulesLoaded: row.repo_rules_loaded ? JSON.parse(String(row.repo_rules_loaded)) : [],
      suppressedCount: Number(row.suppressed_count ?? 0),
      unreachableFilteredCount: Number(row.unreachable_filtered_count ?? 0),
      verdict: String(row.verdict),
      totalFixUsd: Number(row.total_fix_usd),
      counts: JSON.parse(String(row.counts)),
      findings,
      notes: JSON.parse(String(row.notes)),
      verificationSummary: row.verification_summary ? JSON.parse(String(row.verification_summary)) : null,
      llmTelemetry: row.llm_telemetry ? JSON.parse(String(row.llm_telemetry)) : null,
      planTier: (row.plan_tier ? String(row.plan_tier) : 'free') as AuditReport['planTier'],
      stage1FindingsJson: row.stage_1_findings_json ? JSON.parse(String(row.stage_1_findings_json)) : [],
      stage3ReviewedIssues: row.stage_3_issues_json ? JSON.parse(String(row.stage_3_issues_json)) : [],
      promptVersions: row.prompt_versions_json ? JSON.parse(String(row.prompt_versions_json)) : null,
      symbolsCount: Number(row.symbols_count),
      edgesCount: Number(row.edges_count),
      chunksCount: Number(row.chunks_count),
      parentAuditId: row.parent_audit_id ? String(row.parent_audit_id) : null,
      errorMessage: row.error_message ? String(row.error_message) : null,
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
      completedAt: row.completed_at ? String(row.completed_at) : null,
    };
  }

  getFileCache(sha256: string): FileCacheRecord | null {
    const row = this.db
      .prepare('SELECT * FROM file_cache WHERE sha256 = ?')
      .get(sha256) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      sha256: String(row.sha256),
      language: String(row.language),
      linesCount: Number(row.lines_count),
      symbols: JSON.parse(String(row.symbols_json)),
      edges: JSON.parse(String(row.edges_json)),
      chunks: JSON.parse(String(row.chunks_json)),
      findings: JSON.parse(String(row.findings_json)),
    };
  }

  setFileCache(record: FileCacheRecord): void {
    this.db
      .prepare(`
        INSERT OR REPLACE INTO file_cache (
          sha256, language, lines_count, symbols_json, edges_json, chunks_json, findings_json, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(
        record.sha256,
        record.language,
        record.linesCount,
        JSON.stringify(record.symbols),
        JSON.stringify(record.edges),
        JSON.stringify(record.chunks),
        JSON.stringify(record.findings),
        new Date().toISOString(),
      );
  }

  replaceIndexForScope(
    repoId: string,
    commitSha: string,
    symbols: CodeSymbol[],
    edges: CodeEdge[],
    chunks: CodeChunk[],
  ): void {
    this.db.exec('BEGIN TRANSACTION');
    try {
      this.db.prepare('DELETE FROM code_symbols WHERE repo_id = ? AND commit_sha = ?').run(repoId, commitSha);
      this.db.prepare('DELETE FROM code_edges WHERE repo_id = ? AND commit_sha = ?').run(repoId, commitSha);
      this.db.prepare('DELETE FROM code_chunks WHERE repo_id = ? AND commit_sha = ?').run(repoId, commitSha);

      const symStmt = this.db.prepare(`
        INSERT OR REPLACE INTO code_symbols (
          id, repo_id, commit_sha, file_path, name, kind, start_line, end_line, signature, is_route, is_auth_middleware
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const s of symbols) {
        symStmt.run(
          `${repoId}:${commitSha}:${s.id}`,
          s.repoId,
          s.commitSha,
          s.file,
          s.name,
          s.kind,
          s.startLine,
          s.endLine,
          s.signature,
          s.isRoute ? 1 : 0,
          s.isAuthMiddleware ? 1 : 0,
        );
      }

      const edgeStmt = this.db.prepare(`
        INSERT INTO code_edges (
          repo_id, commit_sha, from_file, to_file, from_symbol, to_symbol, edge_kind
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
      `);
      for (const e of edges) {
        edgeStmt.run(e.repoId, e.commitSha, e.fromFile, e.toFile, e.fromSymbol ?? null, e.toSymbol ?? null, e.kind);
      }

      const chunkStmt = this.db.prepare(`
        INSERT OR REPLACE INTO code_chunks (
          id, repo_id, commit_sha, file_path, symbol_name, start_line, end_line, content, embedding_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const c of chunks) {
        chunkStmt.run(
          `${repoId}:${commitSha}:${c.id}`,
          repoId,
          commitSha,
          c.file,
          c.symbolName ?? null,
          c.startLine,
          c.endLine,
          c.content,
          JSON.stringify(c.embedding),
        );
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  getSymbolsForScope(repoId: string, commitSha: string): CodeSymbol[] {
    const rows = this.db
      .prepare('SELECT * FROM code_symbols WHERE repo_id = ? AND commit_sha = ?')
      .all(repoId, commitSha) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      repoId: String(r.repo_id),
      commitSha: String(r.commit_sha),
      file: String(r.file_path),
      name: String(r.name),
      kind: String(r.kind) as CodeSymbol['kind'],
      startLine: Number(r.start_line),
      endLine: Number(r.end_line),
      signature: String(r.signature),
      isRoute: Boolean(r.is_route),
      isAuthMiddleware: Boolean(r.is_auth_middleware),
    }));
  }

  getEdgesForScope(repoId: string, commitSha: string): CodeEdge[] {
    const rows = this.db
      .prepare('SELECT * FROM code_edges WHERE repo_id = ? AND commit_sha = ?')
      .all(repoId, commitSha) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      repoId: String(r.repo_id),
      commitSha: String(r.commit_sha),
      fromFile: String(r.from_file),
      toFile: String(r.to_file),
      fromSymbol: r.from_symbol ? String(r.from_symbol) : undefined,
      toSymbol: r.to_symbol ? String(r.to_symbol) : undefined,
      kind: String(r.edge_kind) as CodeEdge['kind'],
    }));
  }

  getChunksForScope(repoId: string, commitSha: string): CodeChunk[] {
    const rows = this.db
      .prepare('SELECT * FROM code_chunks WHERE repo_id = ? AND commit_sha = ?')
      .all(repoId, commitSha) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      repoId: String(r.repo_id),
      commitSha: String(r.commit_sha),
      file: String(r.file_path),
      symbolName: r.symbol_name ? String(r.symbol_name) : undefined,
      startLine: Number(r.start_line),
      endLine: Number(r.end_line),
      content: String(r.content),
      embedding: JSON.parse(String(r.embedding_json)),
    }));
  }

  getIndexedFiles(repoId: string, commitSha: string): Set<string> {
    const rows = this.db
      .prepare('SELECT DISTINCT file_path FROM code_chunks WHERE repo_id = ? AND commit_sha = ?')
      .all(repoId, commitSha) as Array<{ file_path: string }>;
    return new Set(rows.map((r) => r.file_path));
  }

  getOsvCache(cacheKey: string, maxAgeMs = 24 * 60 * 60 * 1000): unknown | null {
    const row = this.db
      .prepare('SELECT response_json, fetched_at FROM osv_cache WHERE cache_key = ?')
      .get(cacheKey) as { response_json: string; fetched_at: number } | undefined;
    if (!row) return null;
    if (Date.now() - row.fetched_at > maxAgeMs) return null;
    try {
      return JSON.parse(row.response_json);
    } catch {
      return null;
    }
  }

  setOsvCache(cacheKey: string, data: unknown): void {
    this.db
      .prepare('INSERT OR REPLACE INTO osv_cache (cache_key, response_json, fetched_at) VALUES (?, ?, ?)')
      .run(cacheKey, JSON.stringify(data), Date.now());
  }

  close(): void {
    this.db.close();
  }
}
