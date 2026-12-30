import crypto from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { fromNodeHeaders } from 'better-auth/node';
import { z } from 'zod';
import { getBetterAuthInstance, isBetterAuthDbReady } from '../server/auth.ts';
import {
  createRazorpayOrderForUser,
  createRazorpaySubscriptionForUser,
  handleRazorpayWebhookEvent,
  isAdminUser,
  runReconciliationJob,
  verifyCronSecretHeader,
} from '../server/billing/razorpayService.ts';
import { defaultWalletStore } from '../server/billing/walletStore.ts';
import { scrubSecrets } from '../server/security/logScrubber.ts';

const CreateOrderSchema = z.object({
  planKey: z.enum(['launch_pass', 'topup_pack']),
});

const PrepayTopUpSchema = z.object({
  newRemainingPaise: z.coerce.number().int().min(0).max(500_000_000).optional(),
  addPaise: z.coerce.number().int().min(1).max(500_000_000).optional(),
  lowBalanceThresholdPaise: z.coerce.number().int().min(0).max(100_000_000).optional(),
});

const SESSION_COOKIE_FALLBACK = 'cc_anon_uid';
const MAX_BODY_BYTES = 1_000_000;

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(body));
}

async function readRawBody(req: IncomingMessage & { body?: unknown }): Promise<Buffer> {
  if (Buffer.isBuffer(req.body)) return req.body;
  if (typeof req.body === 'string') return Buffer.from(req.body, 'utf8');
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new Error('Request payload too large.');
    }
    chunks.push(buf);
  }
  if (chunks.length > 0) return Buffer.concat(chunks);
  if (req.body && typeof req.body === 'object') {
    return Buffer.from(JSON.stringify(req.body), 'utf8');
  }
  return Buffer.alloc(0);
}

async function readJsonBody(req: IncomingMessage & { body?: unknown }): Promise<unknown> {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
    return req.body;
  }
  const raw = await readRawBody(req);
  const text = raw.toString('utf8').trim();
  if (!text) return {};
  return JSON.parse(text);
}

async function resolveSessionUser(
  req: IncomingMessage,
  res: ServerResponse,
): Promise<{ userId: string; email: string | null; isAuthenticated: boolean }> {
  const cookies = parseCookies(req.headers.cookie);

  if (
    isBetterAuthDbReady() &&
    (cookies['better-auth.session_token'] || cookies['__Secure-better-auth.session_token'])
  ) {
    try {
      const baSession = await getBetterAuthInstance().api.getSession({
        headers: fromNodeHeaders(req.headers),
      });
      if (baSession?.user?.id) {
        return {
          userId: baSession.user.id,
          email: baSession.user.email ?? null,
          isAuthenticated: true,
        };
      }
    } catch {
      // Fall through
    }
  }

  const existingAnon = cookies[SESSION_COOKIE_FALLBACK];
  if (existingAnon && /^[0-9a-f-]{36}$/i.test(existingAnon)) {
    return { userId: existingAnon, email: null, isAuthenticated: false };
  }

  const generated = crypto.randomUUID();
  const isProd = process.env.NODE_ENV === 'production';
  res.setHeader(
    'Set-Cookie',
    [
      `${SESSION_COOKIE_FALLBACK}=${generated}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      `Max-Age=${30 * 24 * 3600}`,
      ...(isProd ? ['Secure'] : []),
    ].join('; '),
  );
  return { userId: generated, email: null, isAuthenticated: false };
}

/**
 * Single Vercel Serverless Function powering:
 * - GET  /api/billing/wallet
 * - POST /api/billing/create-order
 * - POST /api/billing/create-subscription
 * - POST /api/webhooks/razorpay        (exact raw body HMAC-SHA256 verification)
 * - POST /api/internal/cron/reconcile  (Bearer CRON_SECRET protected)
 * - GET  /api/admin/margins            (ADMIN_USER_IDS protected)
 * - POST /api/admin/prepay-topup       (ADMIN_USER_IDS protected)
 */
export default async function handler(
  req: IncomingMessage & { originalUrl?: string; body?: unknown },
  res: ServerResponse,
) {
  const rawUrl = req.originalUrl || req.url || '/';
  const pathname = rawUrl.split('?')[0].replace(/\/+$/, '') || '/';
  const method = (req.method || 'GET').toUpperCase();

  try {
    // 1. Razorpay Webhook (exact raw body — NO prior JSON mutation)
    if (method === 'POST' && pathname === '/api/webhooks/razorpay') {
      const rawBody = await readRawBody(req);
      const signature = req.headers['x-razorpay-signature'];
      const eventId = req.headers['x-razorpay-event-id'];
      const outcome = await handleRazorpayWebhookEvent({
        rawBody,
        signatureHeader: Array.isArray(signature) ? signature[0] : signature,
        eventIdHeader: Array.isArray(eventId) ? eventId[0] : eventId,
      });
      sendJson(res, outcome.statusCode, outcome.body);
      return;
    }

    // 2. Internal Reconciliation Cron (CRON_SECRET Bearer auth)
    if (
      (method === 'POST' || method === 'GET') &&
      pathname === '/api/internal/cron/reconcile'
    ) {
      const authHeader = req.headers.authorization;
      if (!verifyCronSecretHeader(Array.isArray(authHeader) ? authHeader[0] : authHeader)) {
        sendJson(res, 401, { error: 'Unauthorized cron request.' });
        return;
      }
      const report = await runReconciliationJob();
      sendJson(res, 200, report);
      return;
    }

    // 3. Wallet Balance Pill & Post-Checkout Polling (`GET /api/billing/wallet`)
    if (method === 'GET' && pathname === '/api/billing/wallet') {
      const identity = await resolveSessionUser(req, res);
      if (!defaultWalletStore.isReady()) {
        sendJson(res, 200, {
          plan: 'free',
          scansAvailable: 0,
          fixUnlocksAvailable: 1,
          chatsAvailable: 3,
          aiBudgetPaiseAvailable: 500,
          subscriptionStatus: 'none',
          currentPeriodEnd: null,
          isAdmin: isAdminUser(identity.userId, identity.email),
          dbConfigured: false,
        });
        return;
      }
      const wallet = await defaultWalletStore.getWalletSummary(identity.userId);
      sendJson(res, 200, {
        plan: wallet.plan,
        scansAvailable: wallet.scansAvailable,
        fixUnlocksAvailable: wallet.fixUnlocksAvailable,
        chatsAvailable: wallet.chatsAvailable,
        aiBudgetPaiseAvailable: wallet.aiBudgetPaiseAvailable,
        subscriptionStatus: wallet.subscriptionStatus,
        currentPeriodEnd: wallet.currentPeriodEnd,
        isAdmin: isAdminUser(identity.userId, identity.email),
        dbConfigured: true,
      });
      return;
    }

    // 4. Create Razorpay Order (`launch_pass` / `topup_pack`)
    if (method === 'POST' && pathname === '/api/billing/create-order') {
      const identity = await resolveSessionUser(req, res);
      if (!identity.isAuthenticated) {
        sendJson(res, 401, { error: 'Sign in required before purchasing credits.' });
        return;
      }
      const raw = await readJsonBody(req);
      const parsed = CreateOrderSchema.safeParse(raw);
      if (!parsed.success) {
        sendJson(res, 400, { error: 'Invalid planKey. Expected launch_pass or topup_pack.' });
        return;
      }
      const order = await createRazorpayOrderForUser({
        userId: identity.userId,
        planKey: parsed.data.planKey,
      });
      sendJson(res, 200, order);
      return;
    }

    // 5. Create Razorpay Subscription (`pro_monthly`)
    if (method === 'POST' && pathname === '/api/billing/create-subscription') {
      const identity = await resolveSessionUser(req, res);
      if (!identity.isAuthenticated) {
        sendJson(res, 401, { error: 'Sign in required before subscribing.' });
        return;
      }
      const sub = await createRazorpaySubscriptionForUser({
        userId: identity.userId,
      });
      sendJson(res, 200, sub);
      return;
    }

    // 6. Admin Margin Dashboard API (`GET /api/admin/margins`)
    if (method === 'GET' && pathname === '/api/admin/margins') {
      const identity = await resolveSessionUser(req, res);
      if (!identity.isAuthenticated || !isAdminUser(identity.userId, identity.email)) {
        sendJson(res, 403, { error: 'Forbidden: admin access required.' });
        return;
      }
      const overview = await defaultWalletStore.getAdminMarginsOverview();
      sendJson(res, 200, overview);
      return;
    }

    // 7. Admin 1-Click Manual Prepay Top-Up (`POST /api/admin/prepay-topup`)
    if (method === 'POST' && pathname === '/api/admin/prepay-topup') {
      const identity = await resolveSessionUser(req, res);
      if (!identity.isAuthenticated || !isAdminUser(identity.userId, identity.email)) {
        sendJson(res, 403, { error: 'Forbidden: admin access required.' });
        return;
      }
      const raw = await readJsonBody(req);
      const parsed = PrepayTopUpSchema.safeParse(raw);
      if (
        !parsed.success ||
        (parsed.data.newRemainingPaise === undefined && parsed.data.addPaise === undefined)
      ) {
        sendJson(res, 400, { error: 'Provide either newRemainingPaise or addPaise (integer INR paise).' });
        return;
      }
      const updated = await defaultWalletStore.recordManualPrepayTopUp(parsed.data);
      sendJson(res, 200, { ok: true, prepayTracker: updated });
      return;
    }

    sendJson(res, 404, { error: 'Not found.' });
  } catch (err) {
    const msg = scrubSecrets(err instanceof Error ? err.message : 'Internal server error.');
    console.error('[api/billing] error:', msg);
    if (!res.headersSent) {
      sendJson(res, 500, {
        error: process.env.NODE_ENV === 'production' ? 'Billing operation failed.' : msg,
      });
    }
  }
}
