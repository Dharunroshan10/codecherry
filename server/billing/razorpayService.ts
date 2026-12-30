import crypto from 'node:crypto';
import {
  BILLING_PLANS,
  formatInrFromPaise,
  getBillingPlan,
  isPurchasableOrderPlan,
  type PlanKey,
} from '../../src/lib/billing/plans.ts';
import { safeLog, scrubSecrets } from '../security/logScrubber.ts';
import {
  defaultAdminAlertDispatcher,
  type AdminAlertDispatcher,
} from './spendGuard.ts';
import {
  defaultWalletStore,
  type WalletStoreInterface,
} from './walletStore.ts';

export interface RazorpayConfig {
  keyId: string;
  keySecret: string;
  webhookSecret: string;
  proPlanId: string;
}

export function loadRazorpayConfig(): RazorpayConfig {
  return {
    keyId: (
      process.env.RAZORPAY_KEY_ID ||
      process.env.NEXT_PUBLIC_RAZORPAY_KEY_ID ||
      process.env.VITE_RAZORPAY_KEY_ID ||
      ''
    ).trim(),
    keySecret: (process.env.RAZORPAY_KEY_SECRET || '').trim(),
    webhookSecret: (process.env.RAZORPAY_WEBHOOK_SECRET || '').trim(),
    proPlanId: (process.env.RAZORPAY_PRO_PLAN_ID || '').trim(),
  };
}

/**
 * Cryptographic HMAC-SHA256 verification of `X-Razorpay-Signature` over the EXACT raw body.
 * Uses `crypto.timingSafeEqual` to eliminate timing side-channels.
 */
export function verifyRazorpayWebhookSignature(params: {
  rawBody: string | Buffer;
  signatureHeader: string | undefined | null;
  webhookSecret?: string;
}): boolean {
  const secret = (params.webhookSecret ?? process.env.RAZORPAY_WEBHOOK_SECRET ?? '').trim();
  const sig = (params.signatureHeader ?? '').trim();
  if (!secret || !sig) return false;

  const expectedHex = crypto
    .createHmac('sha256', secret)
    .update(params.rawBody)
    .digest('hex');

  const expectedBuf = Buffer.from(expectedHex, 'utf8');
  const providedBuf = Buffer.from(sig, 'utf8');
  if (expectedBuf.length !== providedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuf, providedBuf);
}

export type CronAuthStatus = 'ok' | 'unconfigured' | 'unauthorized';

/**
 * Constant-time Bearer token check for `GET`/`POST /api/internal/cron/reconcile`.
 * Fails closed (`'unconfigured'`) when `CRON_SECRET` is unset or empty.
 * Compares UTF-8 byte lengths before `crypto.timingSafeEqual` so mismatched lengths
 * return `'unauthorized'` instead of throwing.
 */
export function authorizeCronRequest(authHeader: string | undefined | null): CronAuthStatus {
  const secret = (process.env.CRON_SECRET || '').trim();
  if (!secret) return 'unconfigured';
  if (!authHeader) return 'unauthorized';
  const match = authHeader.trim().match(/^Bearer\s+(.+)$/i);
  if (!match) return 'unauthorized';
  const token = match[1].trim();
  if (!token) return 'unauthorized';
  const provided = Buffer.from(token, 'utf8');
  const expected = Buffer.from(secret, 'utf8');
  if (provided.byteLength !== expected.byteLength) return 'unauthorized';
  return crypto.timingSafeEqual(provided, expected) ? 'ok' : 'unauthorized';
}

/**
 * Boolean wrapper around `authorizeCronRequest` for backward compatibility.
 */
export function verifyCronSecretHeader(authHeader: string | undefined | null): boolean {
  return authorizeCronRequest(authHeader) === 'ok';
}

/**
 * Checks if the authenticated userId (or verified email) is listed in `ADMIN_USER_IDS`.
 */
export function isAdminUser(userId: string | null | undefined, email?: string | null): boolean {
  const raw = (process.env.ADMIN_USER_IDS || '').trim();
  if (!raw) return false;
  const allowSet = new Set(
    raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );
  if (userId && allowSet.has(userId)) return true;
  if (email && allowSet.has(email.trim().toLowerCase())) return true;
  return false;
}

async function razorpayApiRequest<T>(
  path: string,
  body: Record<string, unknown>,
  cfg = loadRazorpayConfig(),
  fetchFn: typeof fetch = fetch,
): Promise<T> {
  if (!cfg.keyId || !cfg.keySecret) {
    throw new Error('Razorpay credentials (RAZORPAY_KEY_ID / RAZORPAY_KEY_SECRET) are not configured.');
  }
  const authToken = Buffer.from(`${cfg.keyId}:${cfg.keySecret}`).toString('base64');
  const res = await fetchFn(`https://api.razorpay.com/v1${path}`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${authToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`Razorpay API HTTP ${res.status}: ${scrubSecrets(text.slice(0, 200))}`);
  }
  return JSON.parse(text) as T;
}

export async function createRazorpayOrderForUser(params: {
  userId: string;
  planKey: string;
  config?: RazorpayConfig;
  fetchFn?: typeof fetch;
}): Promise<{
  orderId: string;
  amountPaise: number;
  currency: 'INR';
  keyId: string;
  planKey: 'launch_pass' | 'topup_pack';
  planName: string;
}> {
  if (!isPurchasableOrderPlan(params.planKey)) {
    throw new Error(`Invalid one-time order plan key: ${params.planKey}`);
  }
  const plan = BILLING_PLANS[params.planKey];
  const cfg = params.config ?? loadRazorpayConfig();
  const receipt = `cc_${params.planKey}_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`;

  const order = await razorpayApiRequest<{
    id: string;
    amount: number;
    currency: string;
  }>(
    '/orders',
    {
      amount: plan.pricePaise,
      currency: plan.currency,
      receipt: receipt.slice(0, 40),
      notes: {
        user_id: params.userId,
        plan_key: plan.key,
      },
    },
    cfg,
    params.fetchFn,
  );

  return {
    orderId: order.id,
    amountPaise: plan.pricePaise,
    currency: 'INR',
    keyId: cfg.keyId,
    planKey: params.planKey,
    planName: plan.name,
  };
}

export async function createRazorpaySubscriptionForUser(params: {
  userId: string;
  config?: RazorpayConfig;
  fetchFn?: typeof fetch;
}): Promise<{
  subscriptionId: string;
  keyId: string;
  planKey: 'pro_monthly';
  planName: string;
  amountPaise: number;
}> {
  const cfg = params.config ?? loadRazorpayConfig();
  if (!cfg.proPlanId) {
    throw new Error('RAZORPAY_PRO_PLAN_ID is not configured on the server.');
  }
  const plan = BILLING_PLANS.pro_monthly;

  const subscription = await razorpayApiRequest<{
    id: string;
    status: string;
  }>(
    '/subscriptions',
    {
      plan_id: cfg.proPlanId,
      total_count: 120,
      customer_notify: 1,
      notes: {
        user_id: params.userId,
        plan_key: 'pro_monthly',
      },
    },
    cfg,
    params.fetchFn,
  );

  return {
    subscriptionId: subscription.id,
    keyId: cfg.keyId,
    planKey: 'pro_monthly',
    planName: plan.name,
    amountPaise: plan.pricePaise,
  };
}

export interface RazorpayWebhookOutcome {
  statusCode: number;
  body: Record<string, unknown>;
}

/**
 * Single source of truth for Razorpay webhook ingestion.
 * Verifies HMAC-SHA256 on exact raw body first, then executes atomic DB credit mutations.
 */
export async function handleRazorpayWebhookEvent(params: {
  rawBody: string | Buffer;
  signatureHeader: string | undefined | null;
  eventIdHeader?: string | undefined | null;
  webhookSecret?: string;
  walletStore?: WalletStoreInterface;
  alertDispatcher?: AdminAlertDispatcher;
}): Promise<RazorpayWebhookOutcome> {
  const walletStore = params.walletStore ?? defaultWalletStore;
  const alertDispatcher = params.alertDispatcher ?? defaultAdminAlertDispatcher;

  const valid = verifyRazorpayWebhookSignature({
    rawBody: params.rawBody,
    signatureHeader: params.signatureHeader,
    webhookSecret: params.webhookSecret,
  });
  if (!valid) {
    return {
      statusCode: 400,
      body: { ok: false, error: 'Invalid Razorpay webhook signature.' },
    };
  }

  let payload: Record<string, unknown>;
  try {
    const rawStr = Buffer.isBuffer(params.rawBody)
      ? params.rawBody.toString('utf8')
      : params.rawBody;
    payload = JSON.parse(rawStr) as Record<string, unknown>;
  } catch {
    return {
      statusCode: 400,
      body: { ok: false, error: 'Malformed Razorpay webhook JSON payload.' },
    };
  }

  const eventName = typeof payload.event === 'string' ? payload.event : '';
  const payloadObj = (payload.payload ?? {}) as Record<string, { entity?: Record<string, unknown> }>;
  const paymentEntity = payloadObj.payment?.entity ?? {};
  const subscriptionEntity = payloadObj.subscription?.entity ?? {};
  const refundEntity = payloadObj.refund?.entity ?? {};

  const eventId =
    (params.eventIdHeader ?? '').trim() ||
    `${eventName}:${String(paymentEntity.id || subscriptionEntity.id || refundEntity.id || crypto.randomUUID())}`;

  const paymentNotes = (paymentEntity.notes ?? {}) as Record<string, unknown>;
  const subNotes = (subscriptionEntity.notes ?? {}) as Record<string, unknown>;

  if (eventName === 'payment.captured') {
    const paymentId = String(paymentEntity.id ?? '').trim();
    const orderId = typeof paymentEntity.order_id === 'string' ? paymentEntity.order_id : null;
    const userId = String(paymentNotes.user_id ?? subNotes.user_id ?? '').trim();
    const planKeyRaw = String(paymentNotes.plan_key ?? subNotes.plan_key ?? '').trim();

    if (!paymentId || !userId || !planKeyRaw) {
      return {
        statusCode: 200,
        body: { ok: true, ignored: true, reason: 'missing_notes_or_payment_id' },
      };
    }

    // Subscription payments are handled by `subscription.charged` to avoid duplicate triggers when both fire
    if (planKeyRaw === 'pro_monthly' && !orderId) {
      return {
        statusCode: 200,
        body: { ok: true, ignored: true, reason: 'deferred_to_subscription_charged' },
      };
    }

    const plan = getBillingPlan(planKeyRaw);
    if (!plan || plan.key === 'free') {
      return {
        statusCode: 200,
        body: { ok: true, ignored: true, reason: 'unknown_plan_key' },
      };
    }

    const amountPaise =
      typeof paymentEntity.amount === 'number' && paymentEntity.amount > 0
        ? Math.trunc(paymentEntity.amount)
        : plan.pricePaise;

    const granted = await walletStore.grantRazorpayCredits({
      eventId,
      paymentId,
      orderId,
      subscriptionId: null,
      userId,
      planKey: plan.key,
      amountPaise,
      scans: plan.scansGranted,
      fixUnlocks: plan.fixUnlocksGranted,
      chats: plan.chatsGranted,
      budgetPaise: plan.aiBudgetPaiseGranted,
      periodEnd: null,
    });

    safeLog('info', `Razorpay payment.captured processed`, {
      eventId,
      planKey: plan.key,
      duplicate: granted.duplicate,
    });

    if (!granted.duplicate) {
      const contact = await walletStore.getUserContactById?.(userId).catch(() => null);
      const who = contact?.email
        ? `${contact.name ? `${contact.name} (${contact.email})` : contact.email}`
        : userId;
      void alertDispatcher.send({
        dedupKey: `new_payment_${paymentId}`,
        severity: 'INFO',
        title: `New CodeCherry Payment (${plan.name})`,
        message: `${who} purchased ${plan.name} for ${formatInrFromPaise(amountPaise, true)} (payment: ${paymentId}).`,
        metadata: { userId, email: contact?.email ?? null, planKey: plan.key, amountPaise, paymentId },
      });
    }

    return {
      statusCode: 200,
      body: {
        ok: true,
        event: eventName,
        duplicate: granted.duplicate,
        planKey: plan.key,
      },
    };
  }

  if (eventName === 'subscription.charged') {
    const paymentId = String(paymentEntity.id ?? '').trim();
    const subscriptionId = String(subscriptionEntity.id ?? '').trim();
    const userId = String(subNotes.user_id ?? paymentNotes.user_id ?? '').trim();
    const planKeyRaw = String(subNotes.plan_key ?? paymentNotes.plan_key ?? 'pro_monthly').trim();
    const plan = getBillingPlan(planKeyRaw) ?? BILLING_PLANS.pro_monthly;

    if (!paymentId || !userId) {
      return {
        statusCode: 200,
        body: { ok: true, ignored: true, reason: 'missing_subscription_notes' },
      };
    }

    const currentEndUnix =
      typeof subscriptionEntity.current_end === 'number'
        ? subscriptionEntity.current_end
        : Math.floor(Date.now() / 1000) + 30 * 24 * 3600;
    const periodEndIso = new Date(currentEndUnix * 1000).toISOString();

    const amountPaise =
      typeof paymentEntity.amount === 'number' && paymentEntity.amount > 0
        ? Math.trunc(paymentEntity.amount)
        : plan.pricePaise;

    const granted = await walletStore.grantRazorpayCredits({
      eventId,
      paymentId,
      orderId: typeof paymentEntity.order_id === 'string' ? paymentEntity.order_id : null,
      subscriptionId: subscriptionId || null,
      userId,
      planKey: plan.key,
      amountPaise,
      scans: plan.scansGranted,
      fixUnlocks: plan.fixUnlocksGranted,
      chats: plan.chatsGranted,
      budgetPaise: plan.aiBudgetPaiseGranted,
      periodEnd: periodEndIso,
    });

    if (!granted.duplicate) {
      const contact = await walletStore.getUserContactById?.(userId).catch(() => null);
      const who = contact?.email
        ? `${contact.name ? `${contact.name} (${contact.email})` : contact.email}`
        : userId;
      void alertDispatcher.send({
        dedupKey: `new_subscriber_${paymentId}`,
        severity: 'INFO',
        title: 'New CodeCherry Pro Subscriber!',
        message: `${who} subscribed to ${plan.name} (${formatInrFromPaise(amountPaise, true)}/mo). Subscription: ${subscriptionId || 'n/a'} · Payment: ${paymentId}.`,
        metadata: {
          userId,
          email: contact?.email ?? null,
          planKey: plan.key,
          amountPaise,
          subscriptionId: subscriptionId || null,
          paymentId,
          periodEnd: periodEndIso,
        },
      });
    }

    return {
      statusCode: 200,
      body: {
        ok: true,
        event: eventName,
        duplicate: granted.duplicate,
        subscriptionId,
        periodEnd: periodEndIso,
      },
    };
  }

  if (eventName === 'subscription.halted' || eventName === 'subscription.cancelled') {
    const subscriptionId = String(subscriptionEntity.id ?? '').trim();
    const userId = String(subNotes.user_id ?? '').trim() || null;
    const nextStatus = eventName === 'subscription.halted' ? 'halted' : 'cancelled';

    if (subscriptionId) {
      await walletStore.updateSubscriptionStatus({
        userId,
        razorpaySubscriptionId: subscriptionId,
        status: nextStatus,
      });
    }

    return {
      statusCode: 200,
      body: { ok: true, event: eventName, subscriptionStatus: nextStatus },
    };
  }

  if (eventName === 'refund.processed') {
    const refundId = String(refundEntity.id ?? '').trim();
    const paymentId = String(refundEntity.payment_id ?? paymentEntity.id ?? '').trim();
    const planKeyRaw = String(
      (refundEntity.notes as Record<string, unknown> | undefined)?.plan_key ??
        paymentNotes.plan_key ??
        'launch_pass',
    ).trim();
    const plan = getBillingPlan(planKeyRaw as PlanKey) ?? BILLING_PLANS.launch_pass;
    const amountPaise =
      typeof refundEntity.amount === 'number' && refundEntity.amount > 0
        ? Math.trunc(refundEntity.amount)
        : plan.pricePaise;

    if (!paymentId) {
      return {
        statusCode: 200,
        body: { ok: true, ignored: true, reason: 'missing_refund_payment_id' },
      };
    }

    const result = await walletStore.processRazorpayRefund({
      eventId,
      paymentId,
      refundId,
      amountPaise,
      planScans: plan.scansGranted,
      planFixUnlocks: plan.fixUnlocksGranted,
      planChats: plan.chatsGranted,
      planBudgetPaise: plan.aiBudgetPaiseGranted,
    });

    return {
      statusCode: 200,
      body: {
        ...result,
        event: eventName,
      },
    };
  }

  return {
    statusCode: 200,
    body: { ok: true, ignored: true, event: eventName },
  };
}

/**
 * Reconciliation Cron Job:
 * 1. Reaps stale reservations past `expires_at` (`reap_stale_reservations()`).
 * 2. Audits every user wallet against `SUM(wallet_ledger.delta)` and alerts on mismatch.
 * 3. Computes IST daily revenue vs Gemini AI cost vs gross margin % & flags anomaly spikes.
 */
export async function runReconciliationJob(deps?: {
  walletStore?: WalletStoreInterface;
  alertDispatcher?: AdminAlertDispatcher;
}) {
  const walletStore = deps?.walletStore ?? defaultWalletStore;
  const alertDispatcher = deps?.alertDispatcher ?? defaultAdminAlertDispatcher;

  const [reaped, mismatches, dailyIst] = await Promise.all([
    walletStore.reapStaleReservations(),
    walletStore.reconcileWalletsAgainstLedger(),
    walletStore.getIstDailyMarginStats(),
  ]);

  const anomalies: string[] = [];

  if (mismatches.length > 0) {
    anomalies.push(`Detected ${mismatches.length} wallet/ledger balance mismatch(es).`);
    await alertDispatcher.send({
      dedupKey: `reconcile_mismatch_${dailyIst.istDate}`,
      severity: 'URGENT',
      title: 'Wallet vs Ledger Mismatch Detected',
      message: `${mismatches.length} user wallet balance(s) drifted from wallet_ledger sum. Immediate audit recommended.`,
      metadata: { mismatchCount: mismatches.length, sample: mismatches.slice(0, 5) },
    });
  }

  const dailyCapPaise = Number(process.env.GLOBAL_MAX_DAILY_AI_PAISE || 50_000);
  if (dailyIst.aiCostPaise >= Math.floor(dailyCapPaise * 0.8)) {
    anomalies.push(
      `IST daily Gemini AI spend (${dailyIst.aiCostPaise} paise) reached >=80% of cap (${dailyCapPaise} paise).`,
    );
    await alertDispatcher.send({
      dedupKey: `reconcile_spend_spike_${dailyIst.istDate}`,
      severity: 'WARNING',
      title: 'Daily AI Spend Spike Warning',
      message: `IST ${dailyIst.istDate} AI spend reached ₹${(dailyIst.aiCostPaise / 100).toFixed(2)} against ₹${(dailyCapPaise / 100).toFixed(2)} daily cap.`,
      metadata: { dailyIst },
    });
  }

  return {
    ok: true,
    timestamp: new Date().toISOString(),
    reaped,
    ledgerMismatchCount: mismatches.length,
    mismatches,
    dailyIst,
    anomalies,
  };
}

export interface ReconcileCronResponse {
  statusCode: number;
  body: Record<string, unknown>;
}

/**
 * Shared HTTP handler backing both GET and POST `/api/internal/cron/reconcile`
 * across Vercel Serverless (`api/billing.ts`) and Express (`server/index.ts`).
 * Returns compact counts only — no secrets, user IDs, raw code, or stack traces.
 */
export async function handleReconcileCronRequest(params: {
  authHeader: string | undefined | null;
  walletStore?: WalletStoreInterface;
  alertDispatcher?: AdminAlertDispatcher;
}): Promise<ReconcileCronResponse> {
  const authStatus = authorizeCronRequest(params.authHeader);
  if (authStatus === 'unconfigured') {
    return {
      statusCode: 500,
      body: { ok: false, error: 'Service configuration error.' },
    };
  }
  if (authStatus === 'unauthorized') {
    return {
      statusCode: 401,
      body: { ok: false, error: 'Unauthorized.' },
    };
  }

  const report = await runReconciliationJob({
    walletStore: params.walletStore,
    alertDispatcher: params.alertDispatcher,
  });

  return {
    statusCode: 200,
    body: {
      ok: true,
      timestamp: report.timestamp,
      reapedCount: report.reaped.reapedCount,
      freedCredits: report.reaped.freedCredits,
      freedBudgetPaise: report.reaped.freedBudgetPaise,
      ledgerMismatchCount: report.ledgerMismatchCount,
      anomalyCount: report.anomalies.length,
      istDate: report.dailyIst.istDate,
      revenuePaise: report.dailyIst.revenuePaise,
      aiCostPaise: report.dailyIst.aiCostPaise,
      netMarginPaise: report.dailyIst.netMarginPaise,
      grossMarginPercent: report.dailyIst.grossMarginPercent,
    },
  };
}
