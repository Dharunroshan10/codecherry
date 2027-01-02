import crypto from 'node:crypto';
import {
  BILLING_PLANS,
  formatInrFromPaise,
  getBillingPlan,
  type PlanKey,
  type PurchasablePlanKey,
} from '../../src/lib/billing/plans.ts';
import { safeLog, scrubSecrets } from '../security/logScrubber.ts';
import { loadRazorpayConfig } from './razorpayService.ts';
import {
  defaultAdminAlertDispatcher,
  type AdminAlertDispatcher,
} from './spendGuard.ts';
import {
  defaultWalletStore,
  type WalletStoreInterface,
} from './walletStore.ts';

export type DodoEnvironment = 'test_mode' | 'live_mode';
export type BillingProviderKind = 'dodo' | 'razorpay' | 'none';

export interface DodoConfig {
  apiKey: string;
  webhookSecret: string;
  environment: DodoEnvironment;
  baseUrl: string;
  proProductId: string;
  launchPassProductId: string;
  topupProductId: string;
  allowedPaymentMethods: string[];
  returnUrlBase: string;
}

export function loadDodoConfig(): DodoConfig {
  const apiKey = (process.env.DODO_PAYMENTS_API_KEY || '').trim();
  const webhookSecret = (
    process.env.DODO_PAYMENTS_WEBHOOK_KEY ||
    process.env.DODO_WEBHOOK_SECRET ||
    ''
  ).trim();

  const envRaw = (process.env.DODO_PAYMENTS_ENVIRONMENT || '').trim().toLowerCase();
  const environment: DodoEnvironment =
    envRaw === 'live' || envRaw === 'live_mode'
      ? 'live_mode'
      : envRaw === 'test' || envRaw === 'test_mode'
        ? 'test_mode'
        : apiKey.startsWith('dodo_test_')
          ? 'test_mode'
          : 'live_mode';

  const baseUrl =
    environment === 'test_mode'
      ? 'https://test.dodopayments.com'
      : 'https://live.dodopayments.com';

  const allowedPaymentMethods = (process.env.DODO_ALLOWED_PAYMENT_METHODS || '')
    .split(',')
    .map((m) => m.trim())
    .filter(Boolean);

  const returnUrlBase = (
    process.env.BETTER_AUTH_URL ||
    process.env.ALLOWED_ORIGINS?.split(',')[0] ||
    'https://codecherry.vercel.app'
  )
    .trim()
    .replace(/\/+$/, '');

  return {
    apiKey,
    webhookSecret,
    environment,
    baseUrl,
    proProductId: (process.env.DODO_PRO_PRODUCT_ID || '').trim(),
    launchPassProductId: (process.env.DODO_LAUNCH_PASS_PRODUCT_ID || '').trim(),
    topupProductId: (process.env.DODO_TOPUP_PRODUCT_ID || '').trim(),
    allowedPaymentMethods,
    returnUrlBase,
  };
}

export function isDodoPlanConfigured(planKey: PurchasablePlanKey, cfg = loadDodoConfig()): boolean {
  if (!cfg.apiKey) return false;
  return Boolean(resolveDodoProductId(planKey, cfg));
}

export function resolveDodoProductId(planKey: PurchasablePlanKey, cfg = loadDodoConfig()): string {
  if (planKey === 'pro_monthly') return cfg.proProductId;
  if (planKey === 'launch_pass') return cfg.launchPassProductId;
  return cfg.topupProductId;
}

/**
 * Selects the active live checkout provider.
 * Dodo Payments takes priority whenever `DODO_PAYMENTS_API_KEY` is configured.
 */
export function getActiveBillingProvider(): BillingProviderKind {
  const dodo = loadDodoConfig();
  if (dodo.apiKey) return 'dodo';
  const rzp = loadRazorpayConfig();
  if (rzp.keyId && rzp.keySecret) return 'razorpay';
  return 'none';
}

function decodeStandardWebhookSecret(rawSecret: string): Buffer | null {
  const trimmed = rawSecret.trim();
  if (!trimmed) return null;
  const b64Part = trimmed.startsWith('whsec_') ? trimmed.slice('whsec_'.length) : trimmed;
  if (!b64Part) return null;
  try {
    const buf = Buffer.from(b64Part, 'base64');
    return buf.length > 0 ? buf : null;
  } catch {
    return null;
  }
}

/**
 * Cryptographic Standard Webhooks HMAC-SHA256 verification for Dodo Payments.
 * Signed payload format: `${webhook-id}.${webhook-timestamp}.${rawBody}`
 * Supports space-separated rotated keys (`v1,<sig1> v1,<sig2>`) and enforces
 * replay tolerance (default ±300 seconds) with `crypto.timingSafeEqual`.
 */
export function verifyDodoWebhookSignature(params: {
  rawBody: string | Buffer;
  webhookId: string | undefined | null;
  webhookTimestamp: string | undefined | null;
  webhookSignature: string | undefined | null;
  webhookSecret?: string;
  toleranceSec?: number;
  nowSec?: number;
}): boolean {
  const secretRaw = (
    params.webhookSecret ??
    process.env.DODO_PAYMENTS_WEBHOOK_KEY ??
    process.env.DODO_WEBHOOK_SECRET ??
    ''
  ).trim();
  const keyBytes = decodeStandardWebhookSecret(secretRaw);
  const webhookId = (params.webhookId ?? '').trim();
  const webhookTimestamp = (params.webhookTimestamp ?? '').trim();
  const webhookSignature = (params.webhookSignature ?? '').trim();

  if (!keyBytes || !webhookId || !webhookTimestamp || !webhookSignature) {
    return false;
  }

  // Enforce replay protection window (±5 minutes by default)
  const tsNum = Number(webhookTimestamp);
  const tolerance = params.toleranceSec ?? 300;
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(tsNum) || tsNum <= 0 || Math.abs(nowSec - tsNum) > tolerance) {
    return false;
  }

  const rawText = Buffer.isBuffer(params.rawBody)
    ? params.rawBody.toString('utf8')
    : params.rawBody;
  const signedContent = `${webhookId}.${webhookTimestamp}.${rawText}`;
  const expectedB64 = crypto
    .createHmac('sha256', keyBytes)
    .update(signedContent, 'utf8')
    .digest('base64');
  const expectedBuf = Buffer.from(expectedB64, 'utf8');

  const candidates = webhookSignature.split(/\s+/).filter(Boolean);
  for (const entry of candidates) {
    const commaIdx = entry.indexOf(',');
    if (commaIdx <= 0) continue;
    const version = entry.slice(0, commaIdx);
    const sig = entry.slice(commaIdx + 1);
    if (version !== 'v1' || !sig) continue;
    const providedBuf = Buffer.from(sig, 'utf8');
    if (providedBuf.byteLength !== expectedBuf.byteLength) continue;
    if (crypto.timingSafeEqual(providedBuf, expectedBuf)) {
      return true;
    }
  }

  return false;
}

function resolveSafeReturnUrl(candidate: string | undefined, fallbackBase: string): string {
  const defaultUrl = `${fallbackBase}/pricing?checkout=dodo&status=return`;
  if (!candidate) return defaultUrl;
  try {
    const parsed = new URL(candidate);
    const allowedOrigins = new Set<string>([new URL(fallbackBase).origin]);
    const configured = (process.env.ALLOWED_ORIGINS || '')
      .split(',')
      .map((s) => s.trim().replace(/\/+$/, ''))
      .filter(Boolean);
    for (const o of configured) {
      try {
        allowedOrigins.add(new URL(o).origin);
      } catch {
        // skip invalid origin
      }
    }
    if (process.env.NODE_ENV !== 'production') {
      allowedOrigins.add('http://localhost:5173');
      allowedOrigins.add('http://127.0.0.1:5173');
      allowedOrigins.add('http://localhost:4173');
      allowedOrigins.add('http://127.0.0.1:4173');
    }
    if (allowedOrigins.has(parsed.origin)) {
      return parsed.toString();
    }
  } catch {
    // fall back to defaultUrl
  }
  return defaultUrl;
}

export class BillingCheckoutError extends Error {
  public readonly statusCode: number;
  public readonly safeMessage: string;

  constructor(statusCode: number, safeMessage: string) {
    super(safeMessage);
    this.name = 'BillingCheckoutError';
    this.statusCode = statusCode;
    this.safeMessage = safeMessage;
  }
}

/**
 * Creates a hosted Dodo Payments checkout session via `POST /checkouts`.
 * Server-side product IDs and plan catalog exclusively control pricing & credits.
 */
export async function createDodoCheckoutSessionForUser(params: {
  userId: string;
  email?: string | null;
  name?: string | null;
  planKey: PurchasablePlanKey;
  returnUrl?: string;
  config?: DodoConfig;
  fetchFn?: typeof fetch;
}): Promise<{
  provider: 'dodo';
  sessionId: string;
  checkoutUrl: string;
  planKey: PurchasablePlanKey;
  planName: string;
  amountPaise: number;
  currency: 'INR';
  scansGranted: number;
}> {
  const cfg = params.config ?? loadDodoConfig();
  if (!cfg.apiKey) {
    throw new BillingCheckoutError(
      400,
      'Dodo Payments is not configured yet. Add DODO_PAYMENTS_API_KEY in Vercel environment variables.',
    );
  }
  const productId = resolveDodoProductId(params.planKey, cfg);
  if (!productId) {
    throw new BillingCheckoutError(
      400,
      `Dodo Payments product ID missing for "${params.planKey}". Set DODO_${params.planKey === 'pro_monthly' ? 'PRO' : params.planKey === 'launch_pass' ? 'LAUNCH_PASS' : 'TOPUP'}_PRODUCT_ID.`,
    );
  }

  const plan = BILLING_PLANS[params.planKey];
  const fetcher = params.fetchFn ?? fetch;

  const payload: Record<string, unknown> = {
    product_cart: [{ product_id: productId, quantity: 1 }],
    return_url: resolveSafeReturnUrl(params.returnUrl, cfg.returnUrlBase),
    metadata: {
      user_id: params.userId,
      plan_key: plan.key,
      provider: 'dodo',
    },
  };

  if (params.email || params.name) {
    payload.customer = {
      ...(params.email ? { email: params.email } : {}),
      ...(params.name ? { name: params.name } : {}),
    };
  }
  if (cfg.allowedPaymentMethods.length > 0) {
    payload.allowed_payment_method_types = cfg.allowedPaymentMethods;
  }

  const explicitEnv = Boolean((process.env.DODO_PAYMENTS_ENVIRONMENT || '').trim());
  const altBaseUrl =
    cfg.baseUrl === 'https://test.dodopayments.com'
      ? 'https://live.dodopayments.com'
      : 'https://test.dodopayments.com';
  const candidateBaseUrls = explicitEnv ? [cfg.baseUrl] : [cfg.baseUrl, altBaseUrl];

  let res: Response | null = null;
  let rawText = '';
  for (let i = 0; i < candidateBaseUrls.length; i++) {
    const baseUrl = candidateBaseUrls[i];
    res = await fetcher(`${baseUrl}/checkouts`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${cfg.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    });
    rawText = await res.text();
    if (res.ok) break;
    if ((res.status === 401 || res.status === 403) && i + 1 < candidateBaseUrls.length) {
      continue;
    }
    break;
  }

  if (!res || !res.ok) {
    const status = res?.status ?? 502;
    const detail = scrubSecrets(rawText.slice(0, 220));
    if (status === 401 || status === 403) {
      throw new BillingCheckoutError(
        502,
        `Dodo Payments rejected the API key (HTTP ${status}) — verify DODO_PAYMENTS_API_KEY, DODO_PAYMENTS_ENVIRONMENT (${cfg.environment}), and that your key has Checkout Sessions Write permission.`,
      );
    }
    if (status === 404 || status === 422 || status === 400) {
      throw new BillingCheckoutError(
        400,
        `Dodo Payments error (HTTP ${status}): ${detail || 'Verify DODO_PRO_PRODUCT_ID matches the active Test/Live mode.'}`,
      );
    }
    throw new BillingCheckoutError(502, `Dodo Payments API HTTP ${status}: ${detail}`);
  }

  const data = JSON.parse(rawText) as { session_id?: string; checkout_url?: string };
  if (!data.session_id || !data.checkout_url) {
    throw new BillingCheckoutError(502, 'Dodo Payments did not return a checkout session URL.');
  }

  return {
    provider: 'dodo',
    sessionId: data.session_id,
    checkoutUrl: data.checkout_url,
    planKey: params.planKey,
    planName: plan.name,
    amountPaise: plan.pricePaise,
    currency: 'INR',
    scansGranted: plan.scansGranted,
  };
}

export interface DodoWebhookOutcome {
  statusCode: number;
  body: Record<string, unknown>;
}

/**
 * Handles incoming Dodo Payments Standard Webhooks idempotently.
 * Grants credits strictly via atomic PostgreSQL `grant_razorpay_credits` RPC
 * (reusing `razorpay_transactions` unique event/payment ledger with `dodo:` prefix).
 */
export async function handleDodoWebhookEvent(params: {
  rawBody: string | Buffer;
  webhookId: string | undefined | null;
  webhookTimestamp: string | undefined | null;
  webhookSignature: string | undefined | null;
  webhookSecret?: string;
  nowSec?: number;
  deps?: {
    walletStore?: WalletStoreInterface;
    alertDispatcher?: AdminAlertDispatcher;
  };
}): Promise<DodoWebhookOutcome> {
  const valid = verifyDodoWebhookSignature({
    rawBody: params.rawBody,
    webhookId: params.webhookId,
    webhookTimestamp: params.webhookTimestamp,
    webhookSignature: params.webhookSignature,
    webhookSecret: params.webhookSecret,
    nowSec: params.nowSec,
  });

  if (!valid) {
    return {
      statusCode: 400,
      body: { ok: false, error: 'Invalid Dodo webhook signature or expired timestamp.' },
    };
  }

  const rawText = Buffer.isBuffer(params.rawBody)
    ? params.rawBody.toString('utf8')
    : params.rawBody;

  let payload: {
    type?: string;
    data?: Record<string, unknown>;
  };
  try {
    payload = JSON.parse(rawText) as { type?: string; data?: Record<string, unknown> };
  } catch {
    return { statusCode: 400, body: { ok: false, error: 'Malformed webhook JSON payload.' } };
  }

  const eventType = String(payload.type ?? '').trim();
  const data = (payload.data && typeof payload.data === 'object' ? payload.data : {}) as Record<
    string,
    unknown
  >;
  const metadata = (data.metadata && typeof data.metadata === 'object' ? data.metadata : {}) as Record<
    string,
    unknown
  >;

  const webhookId = String(params.webhookId ?? '').trim();
  const eventId = `dodo:${webhookId}`;
  const walletStore = params.deps?.walletStore ?? defaultWalletStore;
  const alertDispatcher = params.deps?.alertDispatcher ?? defaultAdminAlertDispatcher;

  // 1. Payment succeeded / Subscription activated or renewed -> idempotent credit grant
  if (
    eventType === 'payment.succeeded' ||
    eventType === 'subscription.active' ||
    eventType === 'subscription.renewed'
  ) {
    const userId = String(metadata.user_id ?? '').trim();
    const planKeyRaw = String(metadata.plan_key ?? (eventType === 'payment.succeeded' ? 'launch_pass' : 'pro_monthly')).trim();
    const plan = getBillingPlan(planKeyRaw as PlanKey);

    if (!userId || !plan || plan.key === 'free') {
      return {
        statusCode: 200,
        body: { ok: true, ignored: true, reason: 'missing_user_or_plan_metadata', event: eventType },
      };
    }

    const rawPaymentId = String(data.payment_id ?? '').trim();
    const rawSubId = String(data.subscription_id ?? '').trim();
    const rawSessionId = String(data.checkout_session_id ?? data.session_id ?? '').trim();

    // Use stable payment_id if provided, otherwise webhook event ID (e.g. subscription.active without payment_id)
    const paymentId = rawPaymentId
      ? `dodo:${rawPaymentId}`
      : rawSubId && eventType === 'subscription.active'
        ? `dodo:sub_init:${rawSubId}`
        : eventId;
    const subscriptionId = rawSubId ? `dodo:${rawSubId}` : null;
    const orderId = rawSessionId ? `dodo:${rawSessionId}` : null;

    // Preserve integer INR paise equivalent from catalog (or Dodo payload integer total_amount if INR)
    const currency = String(data.currency ?? '').toUpperCase();
    const payloadAmount =
      currency === 'INR' && typeof data.total_amount === 'number' && data.total_amount > 0
        ? Math.trunc(data.total_amount)
        : plan.pricePaise;

    const periodEndIso =
      typeof data.next_billing_date === 'string' && data.next_billing_date
        ? new Date(data.next_billing_date).toISOString()
        : plan.periodDays
          ? new Date(Date.now() + plan.periodDays * 24 * 3600 * 1000).toISOString()
          : null;

    const granted = await walletStore.grantRazorpayCredits({
      eventId,
      paymentId,
      orderId,
      subscriptionId,
      userId,
      planKey: plan.key,
      amountPaise: payloadAmount,
      scans: plan.scansGranted,
      fixUnlocks: plan.fixUnlocksGranted,
      chats: plan.chatsGranted,
      budgetPaise: plan.aiBudgetPaiseGranted,
      periodEnd: periodEndIso,
    });

    safeLog('info', `Dodo Payments ${eventType} processed`, {
      eventId,
      paymentId,
      userId,
      planKey: plan.key,
      duplicate: granted.duplicate,
    });

    if (!granted.duplicate) {
      const contact = await walletStore.getUserContactById?.(userId).catch(() => null);
      const who = contact?.email
        ? contact.name
          ? `${contact.name} (${contact.email})`
          : contact.email
        : userId;
      void alertDispatcher.send({
        dedupKey: `dodo_new_payment_${paymentId}`,
        severity: 'INFO',
        title: `New CodeCherry ${plan.name} Purchase (Dodo)!`,
        message: `${who} completed ${plan.name} (${formatInrFromPaise(payloadAmount, true)}) via Dodo Payments · +${plan.scansGranted} AI scans granted.`,
        metadata: {
          provider: 'dodo',
          userId,
          email: contact?.email ?? null,
          planKey: plan.key,
          amountPaise: payloadAmount,
          scansGranted: plan.scansGranted,
          paymentId,
          subscriptionId,
          periodEnd: periodEndIso,
        },
      });
    }

    return {
      statusCode: 200,
      body: {
        ok: true,
        provider: 'dodo',
        event: eventType,
        duplicate: granted.duplicate,
        planKey: plan.key,
        scansGranted: granted.duplicate ? 0 : plan.scansGranted,
        periodEnd: periodEndIso,
      },
    };
  }

  // 2. Subscription status transitions
  if (
    eventType === 'subscription.on_hold' ||
    eventType === 'subscription.paused' ||
    eventType === 'subscription.cancelled' ||
    eventType === 'subscription.expired'
  ) {
    const rawSubId = String(data.subscription_id ?? '').trim();
    const userId = String(metadata.user_id ?? '').trim() || null;
    const nextStatus =
      eventType === 'subscription.on_hold' || eventType === 'subscription.paused'
        ? 'halted'
        : 'cancelled';

    if (rawSubId) {
      await walletStore.updateSubscriptionStatus({
        userId,
        razorpaySubscriptionId: `dodo:${rawSubId}`,
        status: nextStatus,
      });
    }

    return {
      statusCode: 200,
      body: { ok: true, provider: 'dodo', event: eventType, subscriptionStatus: nextStatus },
    };
  }

  // 3. Refunds -> atomic credit revocation
  if (eventType === 'refund.succeeded') {
    const rawPaymentId = String(data.payment_id ?? '').trim();
    const rawRefundId = String(data.refund_id ?? webhookId).trim();
    const planKeyRaw = String(metadata.plan_key ?? 'pro_monthly').trim();
    const plan = getBillingPlan(planKeyRaw as PlanKey) ?? BILLING_PLANS.pro_monthly;
    const currency = String(data.currency ?? '').toUpperCase();
    const amountPaise =
      currency === 'INR' && typeof data.amount === 'number' && data.amount > 0
        ? Math.trunc(data.amount)
        : plan.pricePaise;

    if (!rawPaymentId) {
      return {
        statusCode: 200,
        body: { ok: true, ignored: true, reason: 'missing_refund_payment_id' },
      };
    }

    const result = await walletStore.processRazorpayRefund({
      eventId,
      paymentId: `dodo:${rawPaymentId}`,
      refundId: `dodo:${rawRefundId}`,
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
        provider: 'dodo',
        event: eventType,
      },
    };
  }

  return {
    statusCode: 200,
    body: { ok: true, ignored: true, provider: 'dodo', event: eventType },
  };
}
