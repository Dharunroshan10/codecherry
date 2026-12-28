import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';

export type CreditState = 'NONE' | 'RESERVED' | 'CONSUMED' | 'REFUNDED';
export type PlanTier = 'free' | 'paid' | 'pro';
export type PriorityLane = 'paid_rescan' | 'paid_audit' | 'free_preview';

export const PRIORITY_WEIGHTS: Record<PriorityLane, number> = {
  paid_rescan: 1,
  paid_audit: 2,
  free_preview: 5,
};

export interface UserCreditAccount {
  userId: string;
  balance: number;
  reserved: number;
  planTier: PlanTier;
  dailyAiTokensUsed: number;
  dailyAiResetAt: string;
}

export interface CreditTransaction {
  id: string;
  userId: string;
  auditId: string | null;
  txType: 'grant' | 'reserve' | 'consume' | 'refund' | 'chat_consume' | 'chat_refund';
  state: 'RESERVED' | 'CONSUMED' | 'REFUNDED' | 'GRANTED';
  amount: number;
  externalPaymentId: string | null;
  description: string;
  createdAt: string;
}

export interface ScanCacheEntry {
  cacheKey: string;
  auditId: string;
  reportJson: string;
  expiresAt: number;
  createdAt: string;
}

export interface IdempotencyRecord {
  idemKey: string;
  userId: string;
  auditId: string;
  statusCode: number;
  responseJson: string;
}

export interface DlqEntry {
  id: string;
  auditId: string;
  queueName: string;
  jobId: string;
  attemptsMade: number;
  errorMessage: string;
  payloadJson: string;
  replayed: boolean;
  createdAt: string;
}

export interface ProductionLedgerStats {
  scanCacheHits: number;
  scanCacheMisses: number;
  dlqCount: number;
  waitingForCreditsCount: number;
}

export class InsufficientCreditsError extends Error {
  public readonly statusCode = 402;
  constructor(message = 'Insufficient scan credits.') {
    super(message);
    this.name = 'InsufficientCreditsError';
  }
}

export class ProductionLedger {
  private scanCacheHits = 0;
  private scanCacheMisses = 0;

  constructor(private readonly db: DatabaseSync) {
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS user_credits (
        user_id TEXT PRIMARY KEY,
        balance INTEGER NOT NULL DEFAULT 0 CHECK (balance >= 0),
        reserved INTEGER NOT NULL DEFAULT 0 CHECK (reserved >= 0),
        plan_tier TEXT NOT NULL DEFAULT 'free',
        daily_ai_tokens_used INTEGER NOT NULL DEFAULT 0,
        daily_ai_reset_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS credit_transactions (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        audit_id TEXT,
        tx_type TEXT NOT NULL,
        state TEXT NOT NULL,
        amount INTEGER NOT NULL,
        external_payment_id TEXT UNIQUE,
        description TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_ctx_user ON credit_transactions (user_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_ctx_audit ON credit_transactions (audit_id);

      CREATE TABLE IF NOT EXISTS scan_cache (
        cache_key TEXT PRIMARY KEY,
        audit_id TEXT NOT NULL,
        report_json TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS idempotency_keys (
        idem_key TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        audit_id TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        response_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_meta (
        audit_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        priority_lane TEXT NOT NULL,
        credit_state TEXT NOT NULL DEFAULT 'NONE',
        credits_reserved INTEGER NOT NULL DEFAULT 0,
        cache_hit INTEGER NOT NULL DEFAULT 0,
        tokens_used INTEGER NOT NULL DEFAULT 0,
        waiting_for_credits INTEGER NOT NULL DEFAULT 0,
        stage_status TEXT NOT NULL DEFAULT 'QUEUED',
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_audit_meta_user ON audit_meta (user_id, waiting_for_credits);

      CREATE TABLE IF NOT EXISTS audit_dlq (
        id TEXT PRIMARY KEY,
        audit_id TEXT NOT NULL,
        queue_name TEXT NOT NULL,
        job_id TEXT NOT NULL,
        attempts_made INTEGER NOT NULL DEFAULT 0,
        error_message TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        replayed INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
    `);
  }

  ensureUserAccount(userId: string, initialCredits = 3, planTier: PlanTier = 'free'): UserCreditAccount {
    const existing = this.db
      .prepare('SELECT * FROM user_credits WHERE user_id = ?')
      .get(userId) as Record<string, unknown> | undefined;

    const now = new Date().toISOString();
    if (!existing) {
      this.db
        .prepare(
          'INSERT INTO user_credits (user_id, balance, reserved, plan_tier, daily_ai_tokens_used, daily_ai_reset_at, updated_at) VALUES (?, ?, 0, ?, 0, ?, ?)',
        )
        .run(userId, initialCredits, planTier, now, now);
      if (initialCredits > 0) {
        this.db
          .prepare(
            'INSERT INTO credit_transactions (id, user_id, audit_id, tx_type, state, amount, external_payment_id, description, created_at) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?)',
          )
          .run(
            `tx-${crypto.randomUUID().slice(0, 12)}`,
            userId,
            'grant',
            'GRANTED',
            initialCredits,
            `signup:${userId}`,
            `Initial free starter credits (${initialCredits})`,
            now,
          );
      }
      return {
        userId,
        balance: initialCredits,
        reserved: 0,
        planTier,
        dailyAiTokensUsed: 0,
        dailyAiResetAt: now,
      };
    }

    // Daily token window reset
    const resetMs = new Date(String(existing.daily_ai_reset_at)).getTime();
    let dailyUsed = Number(existing.daily_ai_tokens_used);
    let resetAt = String(existing.daily_ai_reset_at);
    if (Date.now() - resetMs > 24 * 60 * 60 * 1000) {
      dailyUsed = 0;
      resetAt = now;
      this.db
        .prepare('UPDATE user_credits SET daily_ai_tokens_used = 0, daily_ai_reset_at = ?, updated_at = ? WHERE user_id = ?')
        .run(now, now, userId);
    }

    return {
      userId: String(existing.user_id),
      balance: Number(existing.balance),
      reserved: Number(existing.reserved),
      planTier: String(existing.plan_tier) as PlanTier,
      dailyAiTokensUsed: dailyUsed,
      dailyAiResetAt: resetAt,
    };
  }

  /**
   * Atomically reserves credits inside a transaction (BEGIN IMMEDIATE mirrors SELECT ... FOR UPDATE).
   */
  reserveCredit(userId: string, auditId: string, amount: number, description: string): boolean {
    if (amount <= 0) return true;
    this.ensureUserAccount(userId);
    const now = new Date().toISOString();

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.db
        .prepare('SELECT balance, reserved FROM user_credits WHERE user_id = ?')
        .get(userId) as { balance: number; reserved: number };

      if (row.balance < amount) {
        this.db.exec('ROLLBACK');
        return false;
      }

      this.db
        .prepare('UPDATE user_credits SET balance = balance - ?, reserved = reserved + ?, updated_at = ? WHERE user_id = ?')
        .run(amount, amount, now, userId);

      this.db
        .prepare(
          'INSERT INTO credit_transactions (id, user_id, audit_id, tx_type, state, amount, external_payment_id, description, created_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)',
        )
        .run(`tx-${crypto.randomUUID().slice(0, 12)}`, userId, auditId, 'reserve', 'RESERVED', amount, description, now);

      this.db.exec('COMMIT');
      return true;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  consumeReservedCredit(userId: string, auditId: string, amount: number, description: string): void {
    if (amount <= 0) return;
    const now = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const meta = this.db
        .prepare('SELECT credit_state FROM audit_meta WHERE audit_id = ?')
        .get(auditId) as { credit_state?: string } | undefined;
      if (meta?.credit_state === 'CONSUMED' || meta?.credit_state === 'REFUNDED') {
        this.db.exec('COMMIT');
        return;
      }

      this.db
        .prepare('UPDATE user_credits SET reserved = MAX(0, reserved - ?), updated_at = ? WHERE user_id = ?')
        .run(amount, now, userId);

      this.db
        .prepare(
          'UPDATE credit_transactions SET tx_type = ?, state = ?, description = ? WHERE audit_id = ? AND state = ?',
        )
        .run('consume', 'CONSUMED', description, auditId, 'RESERVED');

      this.db
        .prepare('UPDATE audit_meta SET credit_state = ?, updated_at = ? WHERE audit_id = ?')
        .run('CONSUMED', now, auditId);

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  refundReservedCredit(userId: string, auditId: string, amount: number, reason: string): boolean {
    if (amount <= 0) return false;
    const now = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const meta = this.db
        .prepare('SELECT credit_state FROM audit_meta WHERE audit_id = ?')
        .get(auditId) as { credit_state?: string } | undefined;
      if (meta?.credit_state !== 'RESERVED') {
        this.db.exec('COMMIT');
        return false;
      }

      this.db
        .prepare(
          'UPDATE user_credits SET balance = balance + ?, reserved = MAX(0, reserved - ?), updated_at = ? WHERE user_id = ?',
        )
        .run(amount, amount, now, userId);

      // Explicitly insert refund audit row in credit_transactions
      this.db
        .prepare(
          'INSERT INTO credit_transactions (id, user_id, audit_id, tx_type, state, amount, external_payment_id, description, created_at) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)',
        )
        .run(`tx-${crypto.randomUUID().slice(0, 12)}`, userId, auditId, 'refund', 'REFUNDED', amount, reason, now);

      this.db
        .prepare('UPDATE audit_meta SET credit_state = ?, updated_at = ? WHERE audit_id = ?')
        .run('REFUNDED', now, auditId);

      this.db.exec('COMMIT');
      return true;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  consumeChatCredit(userId: string, auditId: string): boolean {
    this.ensureUserAccount(userId);
    const now = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.db
        .prepare('SELECT balance FROM user_credits WHERE user_id = ?')
        .get(userId) as { balance: number };
      if (row.balance < 1) {
        this.db.exec('ROLLBACK');
        return false;
      }
      this.db
        .prepare('UPDATE user_credits SET balance = balance - 1, updated_at = ? WHERE user_id = ?')
        .run(now, userId);
      this.db
        .prepare(
          'INSERT INTO credit_transactions (id, user_id, audit_id, tx_type, state, amount, external_payment_id, description, created_at) VALUES (?, ?, ?, ?, ?, 1, NULL, ?, ?)',
        )
        .run(`tx-${crypto.randomUUID().slice(0, 12)}`, userId, auditId, 'chat_consume', 'CONSUMED', 'Grounded chat message', now);
      this.db.exec('COMMIT');
      return true;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  refundChatCredit(userId: string, auditId: string, reason: string): void {
    const now = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare('UPDATE user_credits SET balance = balance + 1, updated_at = ? WHERE user_id = ?')
        .run(now, userId);
      this.db
        .prepare(
          'INSERT INTO credit_transactions (id, user_id, audit_id, tx_type, state, amount, external_payment_id, description, created_at) VALUES (?, ?, ?, ?, ?, 1, NULL, ?, ?)',
        )
        .run(`tx-${crypto.randomUUID().slice(0, 12)}`, userId, auditId, 'chat_refund', 'REFUNDED', reason, now);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  /**
   * Idempotent billing webhook grant enforced by UNIQUE(external_payment_id).
   */
  grantCreditsIdempotent(params: {
    userId: string;
    amount: number;
    externalPaymentId: string;
    planTier?: PlanTier;
    description: string;
  }): { granted: boolean; duplicate: boolean; account: UserCreditAccount } {
    this.ensureUserAccount(params.userId, 0, params.planTier ?? 'paid');
    const now = new Date().toISOString();

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existingTx = this.db
        .prepare('SELECT id FROM credit_transactions WHERE external_payment_id = ?')
        .get(params.externalPaymentId);
      if (existingTx) {
        this.db.exec('COMMIT');
        return {
          granted: false,
          duplicate: true,
          account: this.ensureUserAccount(params.userId),
        };
      }

      this.db
        .prepare(
          'UPDATE user_credits SET balance = balance + ?, plan_tier = COALESCE(?, plan_tier), updated_at = ? WHERE user_id = ?',
        )
        .run(params.amount, params.planTier ?? null, now, params.userId);

      this.db
        .prepare(
          'INSERT INTO credit_transactions (id, user_id, audit_id, tx_type, state, amount, external_payment_id, description, created_at) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?)',
        )
        .run(
          `tx-${crypto.randomUUID().slice(0, 12)}`,
          params.userId,
          'grant',
          'GRANTED',
          params.amount,
          params.externalPaymentId,
          params.description,
          now,
        );

      this.db.exec('COMMIT');
      return {
        granted: true,
        duplicate: false,
        account: this.ensureUserAccount(params.userId),
      };
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  recordAuditMeta(params: {
    auditId: string;
    userId: string;
    priorityLane: PriorityLane;
    creditState: CreditState;
    creditsReserved: number;
    cacheHit: boolean;
    waitingForCredits?: boolean;
    stageStatus?: string;
  }): void {
    this.db
      .prepare(`
        INSERT OR REPLACE INTO audit_meta (
          audit_id, user_id, priority_lane, credit_state, credits_reserved,
          cache_hit, tokens_used, waiting_for_credits, stage_status, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
      `)
      .run(
        params.auditId,
        params.userId,
        params.priorityLane,
        params.creditState,
        params.creditsReserved,
        params.cacheHit ? 1 : 0,
        params.waitingForCredits ? 1 : 0,
        params.stageStatus ?? 'QUEUED',
        new Date().toISOString(),
      );
  }

  updateAuditStage(auditId: string, stageStatus: string, waitingForCredits?: boolean): void {
    if (waitingForCredits !== undefined) {
      this.db
        .prepare('UPDATE audit_meta SET stage_status = ?, waiting_for_credits = ?, updated_at = ? WHERE audit_id = ?')
        .run(stageStatus, waitingForCredits ? 1 : 0, new Date().toISOString(), auditId);
    } else {
      this.db
        .prepare('UPDATE audit_meta SET stage_status = ?, updated_at = ? WHERE audit_id = ?')
        .run(stageStatus, new Date().toISOString(), auditId);
    }
  }

  getAuditMeta(auditId: string): {
    auditId: string;
    userId: string;
    priorityLane: PriorityLane;
    creditState: CreditState;
    creditsReserved: number;
    cacheHit: boolean;
    tokensUsed: number;
    waitingForCredits: boolean;
    stageStatus: string;
  } | null {
    const r = this.db
      .prepare('SELECT * FROM audit_meta WHERE audit_id = ?')
      .get(auditId) as Record<string, unknown> | undefined;
    if (!r) return null;
    return {
      auditId: String(r.audit_id),
      userId: String(r.user_id),
      priorityLane: String(r.priority_lane) as PriorityLane,
      creditState: String(r.credit_state) as CreditState,
      creditsReserved: Number(r.credits_reserved),
      cacheHit: Boolean(r.cache_hit),
      tokensUsed: Number(r.tokens_used),
      waitingForCredits: Boolean(r.waiting_for_credits),
      stageStatus: String(r.stage_status),
    };
  }

  getWaitingForCreditsAudits(userId: string): Array<{ auditId: string; creditsNeeded: number }> {
    const rows = this.db
      .prepare('SELECT audit_id, credits_reserved FROM audit_meta WHERE user_id = ? AND waiting_for_credits = 1 ORDER BY updated_at ASC')
      .all(userId) as Array<{ audit_id: string; credits_reserved: number }>;
    return rows.map((r) => ({ auditId: r.audit_id, creditsNeeded: Math.max(1, r.credits_reserved) }));
  }

  addAiTokens(userId: string, auditId: string, tokens: number): void {
    if (tokens <= 0) return;
    const now = new Date().toISOString();
    this.db
      .prepare('UPDATE user_credits SET daily_ai_tokens_used = daily_ai_tokens_used + ?, updated_at = ? WHERE user_id = ?')
      .run(tokens, now, userId);
    this.db
      .prepare('UPDATE audit_meta SET tokens_used = tokens_used + ?, updated_at = ? WHERE audit_id = ?')
      .run(tokens, now, auditId);
  }

  getIdempotency(idemKey: string): IdempotencyRecord | null {
    const r = this.db
      .prepare('SELECT * FROM idempotency_keys WHERE idem_key = ?')
      .get(idemKey) as Record<string, unknown> | undefined;
    if (!r) return null;
    return {
      idemKey: String(r.idem_key),
      userId: String(r.user_id),
      auditId: String(r.audit_id),
      statusCode: Number(r.status_code),
      responseJson: String(r.response_json),
    };
  }

  saveIdempotency(record: IdempotencyRecord): void {
    this.db
      .prepare(
        'INSERT OR REPLACE INTO idempotency_keys (idem_key, user_id, audit_id, status_code, response_json, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      )
      .run(record.idemKey, record.userId, record.auditId, record.statusCode, record.responseJson, new Date().toISOString());
  }

  computeScanCacheKey(parts: Record<string, unknown>): string {
    return crypto.createHash('sha256').update(JSON.stringify(parts)).digest('hex');
  }

  getScanCache(cacheKey: string): ScanCacheEntry | null {
    const r = this.db
      .prepare('SELECT * FROM scan_cache WHERE cache_key = ?')
      .get(cacheKey) as Record<string, unknown> | undefined;
    if (!r) {
      this.scanCacheMisses++;
      return null;
    }
    if (Date.now() > Number(r.expires_at)) {
      this.db.prepare('DELETE FROM scan_cache WHERE cache_key = ?').run(cacheKey);
      this.scanCacheMisses++;
      return null;
    }
    this.scanCacheHits++;
    return {
      cacheKey: String(r.cache_key),
      auditId: String(r.audit_id),
      reportJson: String(r.report_json),
      expiresAt: Number(r.expires_at),
      createdAt: String(r.created_at),
    };
  }

  setScanCache(cacheKey: string, auditId: string, report: unknown, ttlMs = 30 * 60 * 1000): void {
    this.db
      .prepare(
        'INSERT OR REPLACE INTO scan_cache (cache_key, audit_id, report_json, expires_at, created_at) VALUES (?, ?, ?, ?, ?)',
      )
      .run(cacheKey, auditId, JSON.stringify(report), Date.now() + ttlMs, new Date().toISOString());
  }

  recordDlq(params: {
    auditId: string;
    queueName: string;
    jobId: string;
    attemptsMade: number;
    errorMessage: string;
    payload: unknown;
  }): DlqEntry {
    const entry: DlqEntry = {
      id: `dlq-${crypto.randomUUID().slice(0, 12)}`,
      auditId: params.auditId,
      queueName: params.queueName,
      jobId: params.jobId,
      attemptsMade: params.attemptsMade,
      errorMessage: params.errorMessage,
      payloadJson: JSON.stringify(params.payload),
      replayed: false,
      createdAt: new Date().toISOString(),
    };
    this.db
      .prepare(
        'INSERT INTO audit_dlq (id, audit_id, queue_name, job_id, attempts_made, error_message, payload_json, replayed, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
      )
      .run(
        entry.id,
        entry.auditId,
        entry.queueName,
        entry.jobId,
        entry.attemptsMade,
        entry.errorMessage,
        entry.payloadJson,
        entry.createdAt,
      );
    return entry;
  }

  listDlq(limit = 50): DlqEntry[] {
    const rows = this.db
      .prepare('SELECT * FROM audit_dlq ORDER BY created_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      auditId: String(r.audit_id),
      queueName: String(r.queue_name),
      jobId: String(r.job_id),
      attemptsMade: Number(r.attempts_made),
      errorMessage: String(r.error_message),
      payloadJson: String(r.payload_json),
      replayed: Boolean(r.replayed),
      createdAt: String(r.created_at),
    }));
  }

  getTransactions(userId: string, limit = 30): CreditTransaction[] {
    const rows = this.db
      .prepare('SELECT * FROM credit_transactions WHERE user_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(userId, limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      userId: String(r.user_id),
      auditId: r.audit_id ? String(r.audit_id) : null,
      txType: String(r.tx_type) as CreditTransaction['txType'],
      state: String(r.state) as CreditTransaction['state'],
      amount: Number(r.amount),
      externalPaymentId: r.external_payment_id ? String(r.external_payment_id) : null,
      description: String(r.description),
      createdAt: String(r.created_at),
    }));
  }

  getStats(): ProductionLedgerStats {
    const dlqRow = this.db.prepare('SELECT COUNT(*) as c FROM audit_dlq').get() as { c: number };
    const waitRow = this.db
      .prepare('SELECT COUNT(*) as c FROM audit_meta WHERE waiting_for_credits = 1')
      .get() as { c: number };
    return {
      scanCacheHits: this.scanCacheHits,
      scanCacheMisses: this.scanCacheMisses,
      dlqCount: Number(dlqRow.c),
      waitingForCreditsCount: Number(waitRow.c),
    };
  }
}
