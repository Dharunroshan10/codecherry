import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';

export type PrRunStatus = 'queued' | 'scanning' | 'completed' | 'failed';

export interface GithubInstallationRow {
  id: string;
  installationId: number;
  accountLogin: string;
  accountType: 'User' | 'Organization';
  userId: string | null;
  createdAt: string;
}

export interface PrAuditRunRow {
  id: string;
  installationId: number;
  repoFullName: string;
  prNumber: number;
  headSha: string;
  baseSha: string | null;
  status: PrRunStatus;
  riskScore: number;
  summaryCommentId: number | null;
  checkRunId: number | null;
  findingsCount: number;
  blastRadiusCount: number;
  reportJson: string | null;
  errorMessage: string | null;
  createdAt: string;
  updatedAt: string;
}

function mapRun(r: Record<string, unknown>): PrAuditRunRow {
  return {
    id: String(r.id),
    installationId: Number(r.installation_id),
    repoFullName: String(r.repo_full_name),
    prNumber: Number(r.pr_number),
    headSha: String(r.head_sha),
    baseSha: r.base_sha ? String(r.base_sha) : null,
    status: String(r.status) as PrRunStatus,
    riskScore: Number(r.risk_score),
    summaryCommentId: r.summary_comment_id === null ? null : Number(r.summary_comment_id),
    checkRunId: r.check_run_id === null ? null : Number(r.check_run_id),
    findingsCount: Number(r.findings_count),
    blastRadiusCount: Number(r.blast_radius_count),
    reportJson: r.report_json ? String(r.report_json) : null,
    errorMessage: r.error_message ? String(r.error_message) : null,
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  };
}

export class GithubStore {
  constructor(private readonly db: DatabaseSync) {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS github_installations (
        id TEXT PRIMARY KEY,
        installation_id INTEGER NOT NULL UNIQUE,
        account_login TEXT NOT NULL,
        account_type TEXT NOT NULL,
        user_id TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS pr_audit_runs (
        id TEXT PRIMARY KEY,
        installation_id INTEGER NOT NULL,
        repo_full_name TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        head_sha TEXT NOT NULL,
        base_sha TEXT,
        status TEXT NOT NULL,
        risk_score INTEGER NOT NULL DEFAULT 0,
        summary_comment_id INTEGER,
        check_run_id INTEGER,
        findings_count INTEGER NOT NULL DEFAULT 0,
        blast_radius_count INTEGER NOT NULL DEFAULT 0,
        report_json TEXT,
        error_message TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (repo_full_name, pr_number, head_sha)
      );
      CREATE INDEX IF NOT EXISTS idx_pr_runs_pr
        ON pr_audit_runs (repo_full_name, pr_number, created_at DESC);

      CREATE TABLE IF NOT EXISTS pr_inline_comments (
        repo_full_name TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        fingerprint TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (repo_full_name, pr_number, fingerprint)
      );
    `);
  }

  upsertInstallation(params: {
    installationId: number;
    accountLogin: string;
    accountType: 'User' | 'Organization';
    userId?: string | null;
  }): GithubInstallationRow {
    const existing = this.getInstallation(params.installationId);
    if (existing) {
      this.db
        .prepare('UPDATE github_installations SET account_login = ?, account_type = ? WHERE installation_id = ?')
        .run(params.accountLogin, params.accountType, params.installationId);
      return { ...existing, accountLogin: params.accountLogin, accountType: params.accountType };
    }
    const row: GithubInstallationRow = {
      id: `ghi-${crypto.randomUUID().slice(0, 12)}`,
      installationId: params.installationId,
      accountLogin: params.accountLogin,
      accountType: params.accountType,
      userId: params.userId ?? null,
      createdAt: new Date().toISOString(),
    };
    this.db
      .prepare(
        'INSERT INTO github_installations (id, installation_id, account_login, account_type, user_id, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      )
      .run(row.id, row.installationId, row.accountLogin, row.accountType, row.userId, row.createdAt);
    return row;
  }

  getInstallation(installationId: number): GithubInstallationRow | null {
    const r = this.db
      .prepare('SELECT * FROM github_installations WHERE installation_id = ?')
      .get(installationId) as Record<string, unknown> | undefined;
    if (!r) return null;
    return {
      id: String(r.id),
      installationId: Number(r.installation_id),
      accountLogin: String(r.account_login),
      accountType: String(r.account_type) as 'User' | 'Organization',
      userId: r.user_id ? String(r.user_id) : null,
      createdAt: String(r.created_at),
    };
  }

  removeInstallation(installationId: number): boolean {
    const res = this.db
      .prepare('DELETE FROM github_installations WHERE installation_id = ?')
      .run(installationId);
    this.db.prepare('DELETE FROM pr_audit_runs WHERE installation_id = ?').run(installationId);
    return Number(res.changes ?? 0) > 0;
  }

  /**
   * Inserts a queued run unless one already exists for (repo, pr, head_sha).
   * A duplicate delivery returns created=false and never schedules another scan.
   * Only a previously FAILED run may be re-queued (manual redelivery from GitHub).
   */
  createRunIfNew(params: {
    installationId: number;
    repoFullName: string;
    prNumber: number;
    headSha: string;
    baseSha?: string | null;
  }): { run: PrAuditRunRow; created: boolean; requeued: boolean } {
    const now = new Date().toISOString();
    const existing = this.getRunByKey(params.repoFullName, params.prNumber, params.headSha);
    if (existing) {
      if (existing.status === 'failed') {
        this.db
          .prepare("UPDATE pr_audit_runs SET status = 'queued', error_message = NULL, updated_at = ? WHERE id = ?")
          .run(now, existing.id);
        return { run: this.getRun(existing.id)!, created: false, requeued: true };
      }
      return { run: existing, created: false, requeued: false };
    }

    const id = `prrun-${crypto.randomUUID().slice(0, 12)}`;
    const res = this.db
      .prepare(`
        INSERT OR IGNORE INTO pr_audit_runs (
          id, installation_id, repo_full_name, pr_number, head_sha, base_sha, status,
          risk_score, findings_count, blast_radius_count, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'queued', 0, 0, 0, ?, ?)
      `)
      .run(id, params.installationId, params.repoFullName, params.prNumber, params.headSha, params.baseSha ?? null, now, now);

    if (Number(res.changes ?? 0) === 0) {
      const dup = this.getRunByKey(params.repoFullName, params.prNumber, params.headSha)!;
      return { run: dup, created: false, requeued: false };
    }
    return { run: this.getRun(id)!, created: true, requeued: false };
  }

  getRun(id: string): PrAuditRunRow | null {
    const r = this.db.prepare('SELECT * FROM pr_audit_runs WHERE id = ?').get(id) as
      | Record<string, unknown>
      | undefined;
    return r ? mapRun(r) : null;
  }

  getRunByKey(repoFullName: string, prNumber: number, headSha: string): PrAuditRunRow | null {
    const r = this.db
      .prepare('SELECT * FROM pr_audit_runs WHERE repo_full_name = ? AND pr_number = ? AND head_sha = ?')
      .get(repoFullName, prNumber, headSha) as Record<string, unknown> | undefined;
    return r ? mapRun(r) : null;
  }

  listRuns(limit = 30): PrAuditRunRow[] {
    const rows = this.db
      .prepare('SELECT * FROM pr_audit_runs ORDER BY created_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map(mapRun);
  }

  listInstallations(limit = 50): GithubInstallationRow[] {
    const rows = this.db
      .prepare('SELECT * FROM github_installations ORDER BY created_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      installationId: Number(r.installation_id),
      accountLogin: String(r.account_login),
      accountType: String(r.account_type) as 'User' | 'Organization',
      userId: r.user_id ? String(r.user_id) : null,
      createdAt: String(r.created_at),
    }));
  }

  updateRun(
    id: string,
    patch: Partial<{
      status: PrRunStatus;
      riskScore: number;
      summaryCommentId: number | null;
      checkRunId: number | null;
      findingsCount: number;
      blastRadiusCount: number;
      reportJson: string | null;
      errorMessage: string | null;
    }>,
  ): void {
    const cols: string[] = [];
    const vals: Array<string | number | null> = [];
    const map: Record<string, string> = {
      status: 'status',
      riskScore: 'risk_score',
      summaryCommentId: 'summary_comment_id',
      checkRunId: 'check_run_id',
      findingsCount: 'findings_count',
      blastRadiusCount: 'blast_radius_count',
      reportJson: 'report_json',
      errorMessage: 'error_message',
    };
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined) continue;
      const col = Object.hasOwn(map, k) ? map[k] : undefined;
      if (!col) continue;
      cols.push(`${col} = ?`);
      vals.push(v as string | number | null);
    }
    cols.push('updated_at = ?');
    vals.push(new Date().toISOString());
    vals.push(id);
    this.db.prepare(`UPDATE pr_audit_runs SET ${cols.join(', ')} WHERE id = ?`).run(...vals);
  }

  /** Latest summary comment id recorded for this PR across all head SHAs (so pushes PATCH in place). */
  getLatestSummaryCommentId(repoFullName: string, prNumber: number): number | null {
    const r = this.db
      .prepare(
        'SELECT summary_comment_id FROM pr_audit_runs WHERE repo_full_name = ? AND pr_number = ? AND summary_comment_id IS NOT NULL ORDER BY created_at DESC LIMIT 1',
      )
      .get(repoFullName, prNumber) as { summary_comment_id: number } | undefined;
    return r ? Number(r.summary_comment_id) : null;
  }

  getPostedInlineFingerprints(repoFullName: string, prNumber: number): Set<string> {
    const rows = this.db
      .prepare('SELECT fingerprint FROM pr_inline_comments WHERE repo_full_name = ? AND pr_number = ?')
      .all(repoFullName, prNumber) as Array<{ fingerprint: string }>;
    return new Set(rows.map((r) => r.fingerprint));
  }

  recordInlineFingerprints(repoFullName: string, prNumber: number, fingerprints: string[]): void {
    const stmt = this.db.prepare(
      'INSERT OR IGNORE INTO pr_inline_comments (repo_full_name, pr_number, fingerprint, created_at) VALUES (?, ?, ?, ?)',
    );
    const now = new Date().toISOString();
    for (const fp of fingerprints) stmt.run(repoFullName, prNumber, fp, now);
  }
}
