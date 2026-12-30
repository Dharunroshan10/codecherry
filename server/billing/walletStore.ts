import crypto from 'node:crypto';
import { Pool } from 'pg';
import type { WalletPlanTier } from '../../src/lib/billing/plans.ts';

export type CreditType = 'scan' | 'fix_unlock' | 'chat';
export type UsageFeatureTag =
  | 'pass_a_triage'
  | 'pass_b_review'
  | 'pass_c_judge'
  | 'chat'
  | 'fix_unlock';

export interface WalletSummary {
  userId: string;
  plan: WalletPlanTier;
  scansPosted: number;
  scansHeld: number;
  scansAvailable: number;
  fixUnlocksPosted: number;
  fixUnlocksHeld: number;
  fixUnlocksAvailable: number;
  chatsPosted: number;
  chatsHeld: number;
  chatsAvailable: number;
  aiBudgetPaisePosted: number;
  aiBudgetPaiseHeld: number;
  aiBudgetPaiseAvailable: number;
  subscriptionStatus: 'none' | 'active' | 'pending' | 'halted' | 'cancelled';
  razorpaySubscriptionId: string | null;
  currentPeriodEnd: string | null;
  updatedAt: string;
}

export interface ReserveCreditsResult {
  ok: boolean;
  reservationId: string | null;
  reason: string;
}

export interface SettleReservationResult {
  ok: boolean;
  status: string;
  actualCostPaise: number;
  prepayRemainingPaise: number;
  lowBalanceTriggered: boolean;
}

export interface ReleaseReservationResult {
  ok: boolean;
  status: string;
}

export interface GrantRazorpayCreditsResult {
  ok: boolean;
  duplicate: boolean;
  reason: string;
}

export interface ReapStaleResult {
  reapedCount: number;
  freedCredits: number;
  freedBudgetPaise: number;
}

export interface AiUsageRecordInput {
  requestId: string;
  reservationId: string | null;
  userId: string;
  auditId: string | null;
  featureTag: UsageFeatureTag;
  modelName: string;
  rateCardVersion: string;
  inputTokens: number;
  cachedInputTokens: number;
  outputTokens: number;
  costPaise: number;
  wasEstimated: boolean;
}

export interface WalletLedgerMismatch {
  userId: string;
  creditType: 'scan' | 'fix_unlock' | 'chat' | 'budget_paise';
  walletPosted: number;
  ledgerSum: number;
  drift: number;
}

export interface IstDailyMarginSummary {
  istDate: string;
  revenuePaise: number;
  aiCostPaise: number;
  netMarginPaise: number;
  grossMarginPercent: number;
  topSpenders: Array<{ userId: string; costPaise: number; calls: number }>;
}

export interface AdminMarginsOverview {
  totalRevenuePaise: number;
  totalRefundedPaise: number;
  netRevenuePaise: number;
  totalAiSpendPaise: number;
  netGrossMarginPaise: number;
  grossMarginPercent: number;
  prepayTracker: {
    estimatedPrepayPaiseRemaining: number;
    lowBalanceAlertThresholdPaise: number;
    lastAlertSentAt: string | null;
    updatedAt: string;
  };
  perModelBreakdown: Array<{
    modelName: string;
    featureTag: string;
    calls: number;
    inputTokens: number;
    cachedInputTokens: number;
    outputTokens: number;
    costPaise: number;
  }>;
  recentLedger: Array<{
    id: string;
    userId: string;
    creditType: string;
    delta: number;
    balanceAfter: number;
    reason: string;
    referenceId: string | null;
    createdAt: string;
  }>;
  recentReservations: Array<{
    id: string;
    userId: string;
    auditId: string | null;
    creditType: string;
    creditsHeld: number;
    budgetPaiseHeld: number;
    actualCostPaise: number | null;
    status: string;
    expiresAt: string;
    createdAt: string;
    closedAt: string | null;
  }>;
  todayIst: IstDailyMarginSummary;
}

export interface WalletStoreInterface {
  isReady(): boolean;
  getWalletSummary(userId: string): Promise<WalletSummary>;
  reserveCredits(params: {
    userId: string;
    idempotencyKey: string;
    auditId: string | null;
    creditType: CreditType;
    creditsNeeded: number;
    budgetPaiseHold: number;
  }): Promise<ReserveCreditsResult>;
  settleReservation(params: {
    reservationId: string;
    actualCostPaise: number;
    creditsConsumed: number;
  }): Promise<SettleReservationResult>;
  releaseReservation(params: {
    reservationId: string;
    reason: string;
  }): Promise<ReleaseReservationResult>;
  recordAiUsage(input: AiUsageRecordInput): Promise<void>;
  grantRazorpayCredits(params: {
    eventId: string;
    paymentId: string;
    orderId: string | null;
    subscriptionId: string | null;
    userId: string;
    planKey: string;
    amountPaise: number;
    scans: number;
    fixUnlocks: number;
    chats: number;
    budgetPaise: number;
    periodEnd: string | null;
  }): Promise<GrantRazorpayCreditsResult>;
  updateSubscriptionStatus(params: {
    userId?: string | null;
    razorpaySubscriptionId: string;
    status: 'active' | 'pending' | 'halted' | 'cancelled';
  }): Promise<boolean>;
  processRazorpayRefund(params: {
    eventId: string;
    paymentId: string;
    refundId: string;
    amountPaise: number;
    planScans: number;
    planFixUnlocks: number;
    planChats: number;
    planBudgetPaise: number;
  }): Promise<{ ok: boolean; duplicate: boolean; revokedScans: number; revokedBudgetPaise: number }>;
  reapStaleReservations(): Promise<ReapStaleResult>;
  reconcileWalletsAgainstLedger(): Promise<WalletLedgerMismatch[]>;
  getIstDailyMarginStats(istDate?: string): Promise<IstDailyMarginSummary>;
  getAdminMarginsOverview(): Promise<AdminMarginsOverview>;
  recordManualPrepayTopUp(params: {
    newRemainingPaise?: number;
    addPaise?: number;
    lowBalanceThresholdPaise?: number;
  }): Promise<{
    estimatedPrepayPaiseRemaining: number;
    lowBalanceAlertThresholdPaise: number;
    updatedAt: string;
  }>;
  shouldSendLowBalanceAlert(cooldownMinutes?: number): Promise<boolean>;
  markLowBalanceAlertSent(): Promise<void>;
  getUserContactById?(userId: string): Promise<{ email: string | null; name: string | null } | null>;
}

function getDatabaseUrl(): string {
  return (
    process.env.DATABASE_URL?.trim() ||
    process.env.POSTGRES_URL?.trim() ||
    process.env.POSTGRES_URL_NON_POOLING?.trim() ||
    ''
  );
}

export function buildWalletPgPool(rawConnectionString: string): Pool {
  const isLocal =
    rawConnectionString.includes('localhost') || rawConnectionString.includes('127.0.0.1');
  let connectionString = rawConnectionString;
  if (!isLocal) {
    try {
      const parsed = new URL(rawConnectionString);
      parsed.searchParams.delete('sslmode');
      parsed.searchParams.delete('uselibpqcompat');
      connectionString = parsed.toString();
    } catch {
      connectionString = rawConnectionString;
    }
  }
  const pool = new Pool({
    connectionString,
    ssl: isLocal ? undefined : { rejectUnauthorized: false },
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 8_000,
  });
  pool.on('error', () => undefined);
  return pool;
}

let sharedPool: Pool | null = null;

export function getSharedWalletPgPool(): Pool | null {
  const url = getDatabaseUrl();
  if (!url) return null;
  if (!sharedPool) {
    sharedPool = buildWalletPgPool(url);
  }
  return sharedPool;
}

export function formatIstDateString(date = new Date()): string {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Kolkata',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(date);
}

export class PostgresWalletStore implements WalletStoreInterface {
  private readonly customPool: Pool | null;

  constructor(pool?: Pool) {
    this.customPool = pool ?? null;
  }

  private requirePool(): Pool {
    const pool = this.customPool ?? getSharedWalletPgPool();
    if (!pool) {
      throw new Error('DATABASE_URL or POSTGRES_URL is not configured for metered wallet storage.');
    }
    return pool;
  }

  public isReady(): boolean {
    return Boolean(this.customPool || getDatabaseUrl());
  }

  public async getWalletSummary(userId: string): Promise<WalletSummary> {
    const pool = this.requirePool();
    await pool.query('SELECT ensure_user_wallet($1)', [userId]);
    const res = await pool.query<{
      user_id: string;
      plan: WalletPlanTier;
      scans_posted: number;
      scans_held: number;
      fix_unlocks_posted: number;
      fix_unlocks_held: number;
      chat_posted: number;
      chat_held: number;
      ai_budget_paise_posted: string;
      ai_budget_paise_held: string;
      subscription_status: WalletSummary['subscriptionStatus'];
      razorpay_subscription_id: string | null;
      current_period_end: Date | null;
      updated_at: Date;
    }>(
      `SELECT
         user_id, plan,
         scans_posted, scans_held,
         fix_unlocks_posted, fix_unlocks_held,
         chat_posted, chat_held,
         ai_budget_paise_posted, ai_budget_paise_held,
         subscription_status, razorpay_subscription_id,
         current_period_end, updated_at
       FROM user_wallets
       WHERE user_id = $1`,
      [userId],
    );

    const row = res.rows[0];
    const scansPosted = Number(row.scans_posted);
    const scansHeld = Number(row.scans_held);
    const fixUnlocksPosted = Number(row.fix_unlocks_posted);
    const fixUnlocksHeld = Number(row.fix_unlocks_held);
    const chatsPosted = Number(row.chat_posted);
    const chatsHeld = Number(row.chat_held);
    const aiBudgetPosted = Number(row.ai_budget_paise_posted);
    const aiBudgetHeld = Number(row.ai_budget_paise_held);

    return {
      userId: row.user_id,
      plan: row.plan,
      scansPosted,
      scansHeld,
      scansAvailable: Math.max(0, scansPosted - scansHeld),
      fixUnlocksPosted,
      fixUnlocksHeld,
      fixUnlocksAvailable: Math.max(0, fixUnlocksPosted - fixUnlocksHeld),
      chatsPosted,
      chatsHeld,
      chatsAvailable: Math.max(0, chatsPosted - chatsHeld),
      aiBudgetPaisePosted: aiBudgetPosted,
      aiBudgetPaiseHeld: aiBudgetHeld,
      aiBudgetPaiseAvailable: Math.max(0, aiBudgetPosted - aiBudgetHeld),
      subscriptionStatus: row.subscription_status,
      razorpaySubscriptionId: row.razorpay_subscription_id,
      currentPeriodEnd: row.current_period_end ? row.current_period_end.toISOString() : null,
      updatedAt: row.updated_at.toISOString(),
    };
  }

  public async reserveCredits(params: {
    userId: string;
    idempotencyKey: string;
    auditId: string | null;
    creditType: CreditType;
    creditsNeeded: number;
    budgetPaiseHold: number;
  }): Promise<ReserveCreditsResult> {
    const pool = this.requirePool();
    const res = await pool.query<{
      ok: boolean;
      reservation_id: string | null;
      reason: string;
    }>(
      `SELECT ok, reservation_id, reason
       FROM reserve_credits($1, $2, $3, $4, $5, $6)`,
      [
        params.userId,
        params.idempotencyKey,
        params.auditId,
        params.creditType,
        Math.max(0, Math.trunc(params.creditsNeeded)),
        Math.max(0, Math.trunc(params.budgetPaiseHold)),
      ],
    );
    const row = res.rows[0];
    return {
      ok: Boolean(row?.ok),
      reservationId: row?.reservation_id ?? null,
      reason: row?.reason ?? 'unknown_error',
    };
  }

  public async settleReservation(params: {
    reservationId: string;
    actualCostPaise: number;
    creditsConsumed: number;
  }): Promise<SettleReservationResult> {
    const pool = this.requirePool();
    const res = await pool.query<{
      ok: boolean;
      status: string;
      actual_cost_paise: string;
      prepay_remaining_paise: string;
      low_balance_triggered: boolean;
    }>(
      `SELECT ok, status, actual_cost_paise, prepay_remaining_paise, low_balance_triggered
       FROM settle_reservation($1::uuid, $2::bigint, $3::integer)`,
      [
        params.reservationId,
        Math.max(0, Math.trunc(params.actualCostPaise)),
        Math.max(0, Math.trunc(params.creditsConsumed)),
      ],
    );
    const row = res.rows[0];
    return {
      ok: Boolean(row?.ok),
      status: row?.status ?? 'ERROR',
      actualCostPaise: Number(row?.actual_cost_paise ?? 0),
      prepayRemainingPaise: Number(row?.prepay_remaining_paise ?? 0),
      lowBalanceTriggered: Boolean(row?.low_balance_triggered),
    };
  }

  public async releaseReservation(params: {
    reservationId: string;
    reason: string;
  }): Promise<ReleaseReservationResult> {
    const pool = this.requirePool();
    const res = await pool.query<{ ok: boolean; status: string }>(
      `SELECT ok, status FROM release_reservation($1::uuid, $2)`,
      [params.reservationId, params.reason.slice(0, 160)],
    );
    const row = res.rows[0];
    return {
      ok: Boolean(row?.ok),
      status: row?.status ?? 'ERROR',
    };
  }

  public async recordAiUsage(input: AiUsageRecordInput): Promise<void> {
    const pool = this.requirePool();
    await pool.query(
      `INSERT INTO ai_usage_ledger (
         request_id, reservation_id, user_id, audit_id,
         feature_tag, model_name, rate_card_version,
         input_tokens, cached_input_tokens, output_tokens,
         cost_paise, was_estimated
       )
       VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       ON CONFLICT (request_id) DO NOTHING`,
      [
        input.requestId,
        input.reservationId,
        input.userId,
        input.auditId,
        input.featureTag,
        input.modelName,
        input.rateCardVersion,
        Math.max(0, Math.trunc(input.inputTokens)),
        Math.max(0, Math.trunc(input.cachedInputTokens)),
        Math.max(0, Math.trunc(input.outputTokens)),
        Math.max(0, Math.trunc(input.costPaise)),
        Boolean(input.wasEstimated),
      ],
    );
  }

  public async grantRazorpayCredits(params: {
    eventId: string;
    paymentId: string;
    orderId: string | null;
    subscriptionId: string | null;
    userId: string;
    planKey: string;
    amountPaise: number;
    scans: number;
    fixUnlocks: number;
    chats: number;
    budgetPaise: number;
    periodEnd: string | null;
  }): Promise<GrantRazorpayCreditsResult> {
    const pool = this.requirePool();
    const res = await pool.query<{ ok: boolean; duplicate: boolean; reason: string }>(
      `SELECT ok, duplicate, reason
       FROM grant_razorpay_credits(
         $1, $2, $3, $4, $5, $6, $7::bigint,
         $8::integer, $9::integer, $10::integer,
         $11::bigint, $12::timestamptz
       )`,
      [
        params.eventId,
        params.paymentId,
        params.orderId,
        params.subscriptionId,
        params.userId,
        params.planKey,
        Math.max(0, Math.trunc(params.amountPaise)),
        Math.max(0, Math.trunc(params.scans)),
        Math.max(0, Math.trunc(params.fixUnlocks)),
        Math.max(0, Math.trunc(params.chats)),
        Math.max(0, Math.trunc(params.budgetPaise)),
        params.periodEnd,
      ],
    );
    const row = res.rows[0];
    return {
      ok: Boolean(row?.ok),
      duplicate: Boolean(row?.duplicate),
      reason: row?.reason ?? 'error',
    };
  }

  public async updateSubscriptionStatus(params: {
    userId?: string | null;
    razorpaySubscriptionId: string;
    status: 'active' | 'pending' | 'halted' | 'cancelled';
  }): Promise<boolean> {
    const pool = this.requirePool();
    const res = await pool.query(
      `UPDATE user_wallets
       SET subscription_status = $1,
           updated_at = NOW()
       WHERE razorpay_subscription_id = $2
          OR ($3::text IS NOT NULL AND user_id = $3)`,
      [params.status, params.razorpaySubscriptionId, params.userId ?? null],
    );
    return (res.rowCount ?? 0) > 0;
  }

  public async processRazorpayRefund(params: {
    eventId: string;
    paymentId: string;
    refundId: string;
    amountPaise: number;
    planScans: number;
    planFixUnlocks: number;
    planChats: number;
    planBudgetPaise: number;
  }): Promise<{ ok: boolean; duplicate: boolean; revokedScans: number; revokedBudgetPaise: number }> {
    const pool = this.requirePool();
    const client = await pool.connect();
    try {
      await client.query('BEGIN');

      const txRes = await client.query<{
        id: string;
        user_id: string;
        status: string;
      }>(
        `SELECT id, user_id, status
         FROM razorpay_transactions
         WHERE razorpay_payment_id = $1
         FOR UPDATE`,
        [params.paymentId],
      );

      const tx = txRes.rows[0];
      if (!tx) {
        await client.query('ROLLBACK');
        return { ok: false, duplicate: false, revokedScans: 0, revokedBudgetPaise: 0 };
      }

      if (tx.status === 'refunded') {
        await client.query('COMMIT');
        return { ok: true, duplicate: true, revokedScans: 0, revokedBudgetPaise: 0 };
      }

      const walletRes = await client.query<{
        scans_posted: number;
        scans_held: number;
        fix_unlocks_posted: number;
        fix_unlocks_held: number;
        chat_posted: number;
        chat_held: number;
        ai_budget_paise_posted: string;
        ai_budget_paise_held: string;
      }>(
        `SELECT
           scans_posted, scans_held,
           fix_unlocks_posted, fix_unlocks_held,
           chat_posted, chat_held,
           ai_budget_paise_posted, ai_budget_paise_held
         FROM user_wallets
         WHERE user_id = $1
         FOR UPDATE`,
        [tx.user_id],
      );

      const w = walletRes.rows[0];
      const availScans = Math.max(0, Number(w.scans_posted) - Number(w.scans_held));
      const availFix = Math.max(0, Number(w.fix_unlocks_posted) - Number(w.fix_unlocks_held));
      const availChats = Math.max(0, Number(w.chat_posted) - Number(w.chat_held));
      const availBudget = Math.max(0, Number(w.ai_budget_paise_posted) - Number(w.ai_budget_paise_held));

      const revokeScans = Math.min(availScans, Math.max(0, Math.trunc(params.planScans)));
      const revokeFix = Math.min(availFix, Math.max(0, Math.trunc(params.planFixUnlocks)));
      const revokeChats = Math.min(availChats, Math.max(0, Math.trunc(params.planChats)));
      const revokeBudget = Math.min(availBudget, Math.max(0, Math.trunc(params.planBudgetPaise)));

      const updatedWallet = await client.query<{
        scans_posted: number;
        fix_unlocks_posted: number;
        chat_posted: number;
        ai_budget_paise_posted: string;
      }>(
        `UPDATE user_wallets
         SET scans_posted = scans_posted - $2,
             fix_unlocks_posted = fix_unlocks_posted - $3,
             chat_posted = chat_posted - $4,
             ai_budget_paise_posted = ai_budget_paise_posted - $5,
             updated_at = NOW()
         WHERE user_id = $1
         RETURNING scans_posted, fix_unlocks_posted, chat_posted, ai_budget_paise_posted`,
        [tx.user_id, revokeScans, revokeFix, revokeChats, revokeBudget],
      );

      const next = updatedWallet.rows[0];

      await client.query(
        `UPDATE razorpay_transactions SET status = 'refunded' WHERE id = $1`,
        [tx.id],
      );

      const ledgerWrites: Array<[string, number, number]> = [
        ['scan', revokeScans, Number(next.scans_posted)],
        ['fix_unlock', revokeFix, Number(next.fix_unlocks_posted)],
        ['chat', revokeChats, Number(next.chat_posted)],
        ['budget_paise', revokeBudget, Number(next.ai_budget_paise_posted)],
      ];

      for (const [creditType, revokedAmt, balAfter] of ledgerWrites) {
        if (revokedAmt > 0) {
          await client.query(
            `INSERT INTO wallet_ledger (user_id, idempotency_key, credit_type, delta, balance_after, reason, reference_id)
             VALUES ($1, $2, $3, $4, $5, 'refund_reversal', $6)
             ON CONFLICT (idempotency_key) DO NOTHING`,
            [
              tx.user_id,
              `refund:${params.eventId}:${creditType}`,
              creditType,
              -revokedAmt,
              balAfter,
              params.refundId || params.paymentId,
            ],
          );
        }
      }

      await client.query('COMMIT');
      return {
        ok: true,
        duplicate: false,
        revokedScans: revokeScans,
        revokedBudgetPaise: revokeBudget,
      };
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  public async reapStaleReservations(): Promise<ReapStaleResult> {
    const pool = this.requirePool();
    const res = await pool.query<{
      reaped_count: number;
      freed_credits: string;
      freed_budget_paise: string;
    }>(`SELECT reaped_count, freed_credits, freed_budget_paise FROM reap_stale_reservations()`);
    const row = res.rows[0];
    return {
      reapedCount: Number(row?.reaped_count ?? 0),
      freedCredits: Number(row?.freed_credits ?? 0),
      freedBudgetPaise: Number(row?.freed_budget_paise ?? 0),
    };
  }

  public async reconcileWalletsAgainstLedger(): Promise<WalletLedgerMismatch[]> {
    const pool = this.requirePool();
    const res = await pool.query<{
      user_id: string;
      credit_type: 'scan' | 'fix_unlock' | 'chat' | 'budget_paise';
      wallet_posted: string;
      ledger_sum: string;
    }>(`
      WITH ledger_sums AS (
        SELECT user_id, credit_type, COALESCE(SUM(delta), 0)::BIGINT AS total_delta
        FROM wallet_ledger
        GROUP BY user_id, credit_type
      ),
      wallet_expanded AS (
        SELECT user_id, 'scan'::TEXT AS credit_type, scans_posted::BIGINT AS posted FROM user_wallets
        UNION ALL
        SELECT user_id, 'fix_unlock'::TEXT, fix_unlocks_posted::BIGINT FROM user_wallets
        UNION ALL
        SELECT user_id, 'chat'::TEXT, chat_posted::BIGINT FROM user_wallets
        UNION ALL
        SELECT user_id, 'budget_paise'::TEXT, ai_budget_paise_posted::BIGINT FROM user_wallets
      )
      SELECT
        w.user_id,
        w.credit_type,
        w.posted AS wallet_posted,
        COALESCE(l.total_delta, 0) AS ledger_sum
      FROM wallet_expanded w
      LEFT JOIN ledger_sums l
        ON l.user_id = w.user_id AND l.credit_type = w.credit_type
      WHERE w.posted <> COALESCE(l.total_delta, 0)
      LIMIT 100
    `);

    return res.rows.map((r) => {
      const walletPosted = Number(r.wallet_posted);
      const ledgerSum = Number(r.ledger_sum);
      return {
        userId: r.user_id,
        creditType: r.credit_type,
        walletPosted,
        ledgerSum,
        drift: walletPosted - ledgerSum,
      };
    });
  }

  public async getIstDailyMarginStats(istDate = formatIstDateString()): Promise<IstDailyMarginSummary> {
    const pool = this.requirePool();

    const [revRes, costRes, topRes] = await Promise.all([
      pool.query<{ rev: string }>(
        `SELECT COALESCE(SUM(amount_paise), 0)::BIGINT AS rev
         FROM razorpay_transactions
         WHERE status = 'captured'
           AND (created_at AT TIME ZONE 'Asia/Kolkata')::DATE = $1::DATE`,
        [istDate],
      ),
      pool.query<{ cost: string }>(
        `SELECT COALESCE(SUM(cost_paise), 0)::BIGINT AS cost
         FROM ai_usage_ledger
         WHERE (created_at AT TIME ZONE 'Asia/Kolkata')::DATE = $1::DATE`,
        [istDate],
      ),
      pool.query<{ user_id: string; cost: string; calls: string }>(
        `SELECT user_id, COALESCE(SUM(cost_paise), 0)::BIGINT AS cost, COUNT(*)::BIGINT AS calls
         FROM ai_usage_ledger
         WHERE (created_at AT TIME ZONE 'Asia/Kolkata')::DATE = $1::DATE
         GROUP BY user_id
         ORDER BY cost DESC
         LIMIT 10`,
        [istDate],
      ),
    ]);

    const revenuePaise = Number(revRes.rows[0]?.rev ?? 0);
    const aiCostPaise = Number(costRes.rows[0]?.cost ?? 0);
    const netMarginPaise = revenuePaise - aiCostPaise;
    const grossMarginPercent =
      revenuePaise > 0 ? Math.round((netMarginPaise / revenuePaise) * 10_000) / 100 : aiCostPaise > 0 ? -100 : 100;

    return {
      istDate,
      revenuePaise,
      aiCostPaise,
      netMarginPaise,
      grossMarginPercent,
      topSpenders: topRes.rows.map((r) => ({
        userId: r.user_id,
        costPaise: Number(r.cost),
        calls: Number(r.calls),
      })),
    };
  }

  public async getAdminMarginsOverview(): Promise<AdminMarginsOverview> {
    const pool = this.requirePool();
    const [totalsRev, totalsCost, prepayRes, modelRes, ledgerRes, resvRes, todayIst] =
      await Promise.all([
        pool.query<{ captured: string; refunded: string }>(`
          SELECT
            COALESCE(SUM(CASE WHEN status = 'captured' THEN amount_paise ELSE 0 END), 0)::BIGINT AS captured,
            COALESCE(SUM(CASE WHEN status = 'refunded' THEN amount_paise ELSE 0 END), 0)::BIGINT AS refunded
          FROM razorpay_transactions
        `),
        pool.query<{ spend: string }>(`
          SELECT COALESCE(SUM(cost_paise), 0)::BIGINT AS spend FROM ai_usage_ledger
        `),
        pool.query<{
          estimated_prepay_paise_remaining: string;
          low_balance_alert_threshold_paise: string;
          last_alert_sent_at: Date | null;
          updated_at: Date;
        }>(`
          SELECT estimated_prepay_paise_remaining, low_balance_alert_threshold_paise, last_alert_sent_at, updated_at
          FROM platform_prepay_tracker
          WHERE id = 1
        `),
        pool.query<{
          model_name: string;
          feature_tag: string;
          calls: string;
          input_tokens: string;
          cached_input_tokens: string;
          output_tokens: string;
          cost_paise: string;
        }>(`
          SELECT
            model_name,
            feature_tag,
            COUNT(*)::BIGINT AS calls,
            COALESCE(SUM(input_tokens), 0)::BIGINT AS input_tokens,
            COALESCE(SUM(cached_input_tokens), 0)::BIGINT AS cached_input_tokens,
            COALESCE(SUM(output_tokens), 0)::BIGINT AS output_tokens,
            COALESCE(SUM(cost_paise), 0)::BIGINT AS cost_paise
          FROM ai_usage_ledger
          GROUP BY model_name, feature_tag
          ORDER BY cost_paise DESC
        `),
        pool.query<{
          id: string;
          user_id: string;
          credit_type: string;
          delta: string;
          balance_after: string;
          reason: string;
          reference_id: string | null;
          created_at: Date;
        }>(`
          SELECT id, user_id, credit_type, delta, balance_after, reason, reference_id, created_at
          FROM wallet_ledger
          ORDER BY created_at DESC
          LIMIT 40
        `),
        pool.query<{
          id: string;
          user_id: string;
          audit_id: string | null;
          credit_type: string;
          credits_held: number;
          budget_paise_held: string;
          actual_cost_paise: string | null;
          status: string;
          expires_at: Date;
          created_at: Date;
          closed_at: Date | null;
        }>(`
          SELECT id, user_id, audit_id, credit_type, credits_held, budget_paise_held,
                 actual_cost_paise, status, expires_at, created_at, closed_at
          FROM credit_reservations
          ORDER BY created_at DESC
          LIMIT 40
        `),
        this.getIstDailyMarginStats(),
      ]);

    const totalRevenuePaise = Number(totalsRev.rows[0]?.captured ?? 0);
    const totalRefundedPaise = Number(totalsRev.rows[0]?.refunded ?? 0);
    const netRevenuePaise = totalRevenuePaise;
    const totalAiSpendPaise = Number(totalsCost.rows[0]?.spend ?? 0);
    const netGrossMarginPaise = netRevenuePaise - totalAiSpendPaise;
    const grossMarginPercent =
      netRevenuePaise > 0
        ? Math.round((netGrossMarginPaise / netRevenuePaise) * 10_000) / 100
        : totalAiSpendPaise > 0
          ? -100
          : 100;

    const pRow = prepayRes.rows[0];
    return {
      totalRevenuePaise,
      totalRefundedPaise,
      netRevenuePaise,
      totalAiSpendPaise,
      netGrossMarginPaise,
      grossMarginPercent,
      prepayTracker: {
        estimatedPrepayPaiseRemaining: Number(pRow?.estimated_prepay_paise_remaining ?? 0),
        lowBalanceAlertThresholdPaise: Number(pRow?.low_balance_alert_threshold_paise ?? 20_000),
        lastAlertSentAt: pRow?.last_alert_sent_at ? pRow.last_alert_sent_at.toISOString() : null,
        updatedAt: pRow?.updated_at ? pRow.updated_at.toISOString() : new Date().toISOString(),
      },
      perModelBreakdown: modelRes.rows.map((r) => ({
        modelName: r.model_name,
        featureTag: r.feature_tag,
        calls: Number(r.calls),
        inputTokens: Number(r.input_tokens),
        cachedInputTokens: Number(r.cached_input_tokens),
        outputTokens: Number(r.output_tokens),
        costPaise: Number(r.cost_paise),
      })),
      recentLedger: ledgerRes.rows.map((r) => ({
        id: r.id,
        userId: r.user_id,
        creditType: r.credit_type,
        delta: Number(r.delta),
        balanceAfter: Number(r.balance_after),
        reason: r.reason,
        referenceId: r.reference_id,
        createdAt: r.created_at.toISOString(),
      })),
      recentReservations: resvRes.rows.map((r) => ({
        id: r.id,
        userId: r.user_id,
        auditId: r.audit_id,
        creditType: r.credit_type,
        creditsHeld: Number(r.credits_held),
        budgetPaiseHeld: Number(r.budget_paise_held),
        actualCostPaise: r.actual_cost_paise === null ? null : Number(r.actual_cost_paise),
        status: r.status,
        expiresAt: r.expires_at.toISOString(),
        createdAt: r.created_at.toISOString(),
        closedAt: r.closed_at ? r.closed_at.toISOString() : null,
      })),
      todayIst,
    };
  }

  public async recordManualPrepayTopUp(params: {
    newRemainingPaise?: number;
    addPaise?: number;
    lowBalanceThresholdPaise?: number;
  }): Promise<{
    estimatedPrepayPaiseRemaining: number;
    lowBalanceAlertThresholdPaise: number;
    updatedAt: string;
  }> {
    const pool = this.requirePool();
    const res = await pool.query<{
      estimated_prepay_paise_remaining: string;
      low_balance_alert_threshold_paise: string;
      updated_at: Date;
    }>(
      `UPDATE platform_prepay_tracker
       SET estimated_prepay_paise_remaining = CASE
             WHEN $1::BIGINT IS NOT NULL THEN GREATEST(0, $1::BIGINT)
             ELSE GREATEST(0, estimated_prepay_paise_remaining + COALESCE($2::BIGINT, 0))
           END,
           low_balance_alert_threshold_paise = COALESCE($3::BIGINT, low_balance_alert_threshold_paise),
           last_alert_sent_at = NULL,
           updated_at = NOW()
       WHERE id = 1
       RETURNING estimated_prepay_paise_remaining, low_balance_alert_threshold_paise, updated_at`,
      [
        params.newRemainingPaise !== undefined ? Math.trunc(params.newRemainingPaise) : null,
        params.addPaise !== undefined ? Math.trunc(params.addPaise) : null,
        params.lowBalanceThresholdPaise !== undefined
          ? Math.max(0, Math.trunc(params.lowBalanceThresholdPaise))
          : null,
      ],
    );
    const row = res.rows[0];
    return {
      estimatedPrepayPaiseRemaining: Number(row.estimated_prepay_paise_remaining),
      lowBalanceAlertThresholdPaise: Number(row.low_balance_alert_threshold_paise),
      updatedAt: row.updated_at.toISOString(),
    };
  }

  public async shouldSendLowBalanceAlert(cooldownMinutes = 360): Promise<boolean> {
    const pool = this.requirePool();
    const res = await pool.query<{ should_send: boolean }>(
      `SELECT (
         estimated_prepay_paise_remaining <= low_balance_alert_threshold_paise
         AND (
           last_alert_sent_at IS NULL
           OR last_alert_sent_at < NOW() - ($1::INTEGER || ' minutes')::INTERVAL
         )
       ) AS should_send
       FROM platform_prepay_tracker
       WHERE id = 1`,
      [Math.max(1, Math.trunc(cooldownMinutes))],
    );
    return Boolean(res.rows[0]?.should_send);
  }

  public async markLowBalanceAlertSent(): Promise<void> {
    const pool = this.requirePool();
    await pool.query(
      `UPDATE platform_prepay_tracker SET last_alert_sent_at = NOW() WHERE id = 1`,
    );
  }

  public async getUserContactById(
    userId: string,
  ): Promise<{ email: string | null; name: string | null } | null> {
    try {
      const pool = this.requirePool();
      const res = await pool.query<{ email: string | null; name: string | null }>(
        `SELECT email, name FROM public."user" WHERE id = $1 LIMIT 1`,
        [userId],
      );
      return res.rows[0] ?? null;
    } catch {
      return null;
    }
  }
}

export function createRequestId(prefix = 'req'): string {
  return `${prefix}_${crypto.randomUUID()}`;
}

export const defaultWalletStore = new PostgresWalletStore();
