import crypto from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Pool } from 'pg';
import billingHandler from '../api/billing.ts';
import { loadDotEnv } from '../server/envLoader.ts';
import { handleRazorpayWebhookEvent } from '../server/billing/razorpayService.ts';
import {
  SpendAndRateGuard,
  type AdminAlertDispatcher,
  type AdminAlertPayload,
} from '../server/billing/spendGuard.ts';
import {
  PostgresWalletStore,
  buildWalletPgPool,
} from '../server/billing/walletStore.ts';
import {
  InsufficientCreditsError,
  PrepayExhaustedError,
  runMeteredAuditSession,
  runMeteredChatStream,
  type GeminiClientAdapter,
} from '../src/lib/ai/metered-gateway.ts';
import {
  CURRENT_RATE_CARD_VERSION,
  MODEL_RATE_CARD,
  calculateCostPaise,
  normalizeGeminiUsageMetadata,
} from '../src/lib/ai/rate-card.ts';

loadDotEnv();

const DB_URL =
  process.env.DATABASE_URL?.trim() ||
  process.env.POSTGRES_URL?.trim() ||
  process.env.POSTGRES_URL_NON_POOLING?.trim() ||
  '';

const createdTestUsers: string[] = [];

function makeTestUserId(tag: string): string {
  const id = `test_metered_${tag}_${crypto.randomUUID()}`;
  createdTestUsers.push(id);
  return id;
}

function signRazorpayBody(rawBody: string, secret: string): string {
  return crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
}

async function invokeBillingHandler(params: {
  method: 'GET' | 'POST';
  url: string;
  headers?: Record<string, string>;
}): Promise<{
  statusCode: number;
  headers: Record<string, string>;
  body: Record<string, unknown>;
}> {
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(params.headers ?? {})) {
    headers[k.toLowerCase()] = v;
  }

  const req = {
    method: params.method,
    url: params.url,
    originalUrl: params.url,
    headers,
    async *[Symbol.asyncIterator]() {
      // No body for reconcile GET/POST
    },
  } as unknown as IncomingMessage & { originalUrl?: string; body?: unknown };

  const resHeaders: Record<string, string> = {};
  let rawOutput = '';

  const res = {
    statusCode: 200,
    headersSent: false,
    setHeader(name: string, value: string | number | readonly string[]) {
      resHeaders[name.toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value);
    },
    getHeader(name: string) {
      return resHeaders[name.toLowerCase()];
    },
    end(chunk?: unknown) {
      this.headersSent = true;
      if (chunk !== undefined) {
        rawOutput += Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
      }
    },
  } as unknown as ServerResponse;

  await billingHandler(req, res);

  return {
    statusCode: res.statusCode,
    headers: resHeaders,
    body: rawOutput ? (JSON.parse(rawOutput) as Record<string, unknown>) : {},
  };
}

describe('CodeCherry Master Metered AI Gateway, Credit Wallet & Razorpay Billing', () => {
  let pool: Pool;
  let walletStore: PostgresWalletStore;

  beforeAll(async () => {
    if (!DB_URL) {
      throw new Error('DATABASE_URL or POSTGRES_URL is required to run live PostgreSQL metered-gateway tests.');
    }
    pool = buildWalletPgPool(DB_URL);
    walletStore = new PostgresWalletStore(pool);
    await pool.query('SELECT 1');
  }, 20_000);

  afterAll(async () => {
    if (pool && createdTestUsers.length > 0) {
      // Remove synthetic test users (cascades to reservations & razorpay_transactions).
      // wallet_ledger has an immutability trigger on UPDATE/DELETE, so clean up via trigger-safe session or leave isolated test prefix.
      // Instead of disabling trigger globally, clean only child tables that allow cascade after temporarily cleaning test user rows cleanly.
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query('ALTER TABLE wallet_ledger DISABLE TRIGGER trg_wallet_ledger_no_update');
        await client.query('DELETE FROM user_wallets WHERE user_id = ANY($1::text[])', [createdTestUsers]);
        await client.query('ALTER TABLE wallet_ledger ENABLE TRIGGER trg_wallet_ledger_no_update');
        await client.query('COMMIT');
      } catch {
        await client.query('ROLLBACK').catch(() => undefined);
      } finally {
        client.release();
      }
      await pool.end();
    }
  });

  // =========================================================================
  // TEST 1: Concurrency Double-Spend Test (5 parallel requests, 1 credit)
  // =========================================================================
  it(
    '1. Concurrency double-spend: 5 parallel requests with 1 scan credit succeed strictly ONCE and return 402 for the other 4',
    async () => {
    const userId = makeTestUserId('concurrency');

    // Grant exactly 1 scan + ₹40 budget via atomic RPC
    const granted = await walletStore.grantRazorpayCredits({
      eventId: `evt_conc_${crypto.randomUUID()}`,
      paymentId: `pay_conc_${crypto.randomUUID()}`,
      orderId: `order_conc_${crypto.randomUUID()}`,
      subscriptionId: null,
      userId,
      planKey: 'topup_pack',
      amountPaise: 49900,
      scans: 1,
      fixUnlocks: 1,
      chats: 0,
      budgetPaise: 4000,
      periodEnd: null,
    });
    expect(granted.ok).toBe(true);

    const mockGemini: GeminiClientAdapter = {
      async generateContent() {
        await new Promise((r) => setTimeout(r, 80));
        return {
          text: JSON.stringify({ ok: true }),
          usageMetadata: {
            promptTokenCount: 2000,
            cachedContentTokenCount: 500,
            candidatesTokenCount: 400,
          },
          candidates: [{ finishReason: 'STOP' }],
        };
      },
      async generateContentStream() {
        throw new Error('Unused');
      },
    };

    const spendGuard = new SpendAndRateGuard({ globalMaxDailyAiPaise: 1_000_000 });
    const alerts: AdminAlertPayload[] = [];
    const alertDispatcher: AdminAlertDispatcher = {
      async send(p) {
        alerts.push(p);
        return true;
      },
    };

    // Fire 5 simultaneous scan requests with distinct idempotency keys
    const results = await Promise.allSettled(
      Array.from({ length: 5 }, (_, idx) =>
        runMeteredAuditSession({
          userId,
          auditId: `audit-conc-${idx}`,
          idempotencyKey: `idem-conc-${userId}-${idx}`,
          creditsNeeded: 1,
          budgetPaiseHold: 3500,
          deps: { walletStore, spendGuard, geminiClient: mockGemini, alertDispatcher },
          runPasses: async ({ meteredCall }) => {
            const call = await meteredCall({
              featureTag: 'pass_b_review',
              modelTier: 'reasoning',
              prompt: 'Analyze route auth',
              maxOutputTokens: 512,
            });
            return call.text;
          },
        }),
      ),
    );

    const fulfilled = results.filter((r) => r.status === 'fulfilled');
    const rejected = results.filter((r) => r.status === 'rejected') as PromiseRejectedResult[];

    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(4);

    for (const rej of rejected) {
      expect(rej.reason).toBeInstanceOf(InsufficientCreditsError);
      const err = rej.reason as InsufficientCreditsError;
      expect(err.statusCode).toBe(402);
      expect(err.toHttpPayload()).toMatchObject({
        code: 'INSUFFICIENT_CREDITS',
        upgradeUrl: '/billing',
      });
    }

    const walletAfter = await walletStore.getWalletSummary(userId);
    expect(walletAfter.scansPosted).toBe(0);
    expect(walletAfter.scansHeld).toBe(0);
    expect(walletAfter.scansAvailable).toBe(0);
    },
    25_000,
  );

  // =========================================================================
  // TEST 2: Idempotency Retry Test
  // =========================================================================
  it(
    '2. Idempotency: retrying the same idempotency_key after transient error never double-reserves or double-settles credits',
    async () => {
    const userId = makeTestUserId('idempotency');
    const idemKey = `idem-retry-${crypto.randomUUID()}`;

    await walletStore.grantRazorpayCredits({
      eventId: `evt_idem_${crypto.randomUUID()}`,
      paymentId: `pay_idem_${crypto.randomUUID()}`,
      orderId: `order_idem_${crypto.randomUUID()}`,
      subscriptionId: null,
      userId,
      planKey: 'topup_pack',
      amountPaise: 49900,
      scans: 2,
      fixUnlocks: 2,
      chats: 5,
      budgetPaise: 8000,
      periodEnd: null,
    });

    const spendGuard = new SpendAndRateGuard({ globalMaxDailyAiPaise: 1_000_000 });
    let attempt = 0;

    const flakyGemini: GeminiClientAdapter = {
      async generateContent() {
        attempt += 1;
        if (attempt === 1) {
          throw new Error('Transient 500 upstream timeout');
        }
        return {
          text: '{"ok":true}',
          usageMetadata: {
            promptTokenCount: 1500,
            cachedContentTokenCount: 0,
            candidatesTokenCount: 300,
          },
        };
      },
      async generateContentStream() {
        throw new Error('Unused');
      },
    };

    // Attempt 1: transient failure -> releases hold cleanly with 0 credits lost
    await expect(
      runMeteredAuditSession({
        userId,
        auditId: 'audit-retry-1',
        idempotencyKey: idemKey,
        deps: { walletStore, spendGuard, geminiClient: flakyGemini },
        runPasses: async ({ meteredCall }) => {
          await meteredCall({
            featureTag: 'pass_a_triage',
            modelTier: 'fast',
            prompt: 'triage',
            maxOutputTokens: 256,
          });
        },
      }),
    ).rejects.toThrow(/Transient 500/);

    const afterFailure = await walletStore.getWalletSummary(userId);
    expect(afterFailure.scansPosted).toBe(2);
    expect(afterFailure.scansHeld).toBe(0);

    // Attempt 2: retry with SAME idempotency_key -> succeeds and settles ONCE
    const retryOk = await runMeteredAuditSession({
      userId,
      auditId: 'audit-retry-1',
      idempotencyKey: idemKey,
      deps: { walletStore, spendGuard, geminiClient: flakyGemini },
      runPasses: async ({ meteredCall }) => {
        const res = await meteredCall({
          featureTag: 'pass_a_triage',
          modelTier: 'fast',
          prompt: 'triage',
          maxOutputTokens: 256,
        });
        return res.text;
      },
    });
    expect(retryOk.callsMade).toBe(1);

    // Duplicate settle call with same reservationId is a no-op (never double-deducts)
    const duplicateSettle = await walletStore.settleReservation({
      reservationId: retryOk.reservationId,
      actualCostPaise: 999,
      creditsConsumed: 1,
    });
    expect(duplicateSettle.ok).toBe(true);
    expect(duplicateSettle.status).toBe('SETTLED');

    const afterSuccess = await walletStore.getWalletSummary(userId);
    expect(afterSuccess.scansPosted).toBe(1);
    expect(afterSuccess.scansHeld).toBe(0);
    expect(afterSuccess.scansAvailable).toBe(1);

    // Also verify duplicate reserve with SAME idempotency_key after SETTLED is rejected (cannot double-charge)
    const reReserveAfterSettle = await walletStore.reserveCredits({
      userId,
      idempotencyKey: idemKey,
      auditId: 'audit-retry-1',
      creditType: 'scan',
      creditsNeeded: 1,
      budgetPaiseHold: 3500,
    });
    expect(reReserveAfterSettle.ok).toBe(false);
    expect(reReserveAfterSettle.reason).toBe('already_settled');
    },
    25_000,
  );

  // =========================================================================
  // TEST 3: Crash & Reaper Test
  // =========================================================================
  it(
    '3. Crash & Reaper: unsettled reservation past expires_at is cleanly unlocked by reap_stale_reservations()',
    async () => {
    const userId = makeTestUserId('reaper');

    await walletStore.grantRazorpayCredits({
      eventId: `evt_reap_${crypto.randomUUID()}`,
      paymentId: `pay_reap_${crypto.randomUUID()}`,
      orderId: `order_reap_${crypto.randomUUID()}`,
      subscriptionId: null,
      userId,
      planKey: 'topup_pack',
      amountPaise: 49900,
      scans: 1,
      fixUnlocks: 0,
      chats: 0,
      budgetPaise: 4000,
      periodEnd: null,
    });

    const hold = await walletStore.reserveCredits({
      userId,
      idempotencyKey: `idem-crash-${crypto.randomUUID()}`,
      auditId: 'audit-crashed-worker',
      creditType: 'scan',
      creditsNeeded: 1,
      budgetPaiseHold: 3500,
    });
    expect(hold.ok).toBe(true);
    expect(hold.reservationId).toBeTruthy();

    const duringHold = await walletStore.getWalletSummary(userId);
    expect(duringHold.scansHeld).toBe(1);
    expect(duringHold.scansAvailable).toBe(0);
    expect(duringHold.aiBudgetPaiseHeld).toBe(3500);

    // Simulate worker crash >10 minutes ago by backdating expires_at
    await pool.query(
      `UPDATE credit_reservations
       SET expires_at = NOW() - INTERVAL '15 minutes'
       WHERE id = $1::uuid`,
      [hold.reservationId],
    );

    const reaped = await walletStore.reapStaleReservations();
    expect(reaped.reapedCount).toBeGreaterThanOrEqual(1);

    const afterReap = await walletStore.getWalletSummary(userId);
    expect(afterReap.scansPosted).toBe(1);
    expect(afterReap.scansHeld).toBe(0);
    expect(afterReap.scansAvailable).toBe(1);
    expect(afterReap.aiBudgetPaiseHeld).toBe(0);

    const resRow = await pool.query<{ status: string }>(
      `SELECT status FROM credit_reservations WHERE id = $1::uuid`,
      [hold.reservationId],
    );
    expect(resRow.rows[0]?.status).toBe('EXPIRED');
    },
    25_000,
  );

  // =========================================================================
  // TEST 4: Mid-Stream Abort Test
  // =========================================================================
  it(
    '4. Mid-stream abort: aborting streaming chat settles estimated usage inside finally and closes the hold',
    async () => {
    const userId = makeTestUserId('abort');
    const abortController = new AbortController();

    const streamingGemini: GeminiClientAdapter = {
      async generateContent() {
        throw new Error('Unused');
      },
      async generateContentStream() {
        return {
          async *[Symbol.asyncIterator]() {
            yield { text: 'First chunk of grounded security analysis explaining the RLS exposure. ' };
            // Simulate client closing browser tab mid-stream before final usageMetadata chunk arrives
            abortController.abort();
            yield { text: 'Second chunk that should not be delivered after abort.' };
          },
        };
      },
    };

    const spendGuard = new SpendAndRateGuard({ globalMaxDailyAiPaise: 1_000_000 });
    const receivedChunks: string[] = [];

    const streamOutcome = await runMeteredChatStream({
      userId,
      auditId: 'audit-chat-abort',
      idempotencyKey: `idem-abort-${crypto.randomUUID()}`,
      messages: [{ role: 'user', content: 'Explain finding #1 in plain English.' }],
      signal: abortController.signal,
      onChunk: (chunk) => {
        receivedChunks.push(chunk);
      },
      deps: { walletStore, spendGuard, geminiClient: streamingGemini },
    });

    expect(streamOutcome.aborted).toBe(true);
    expect(streamOutcome.wasEstimated).toBe(true);
    expect(streamOutcome.costPaise).toBeGreaterThan(0);
    expect(receivedChunks).toHaveLength(1);

    // Hold MUST be closed (SETTLED) and 1 chat credit deducted from starter 3 -> 2
    const walletAfter = await walletStore.getWalletSummary(userId);
    expect(walletAfter.chatsPosted).toBe(2);
    expect(walletAfter.chatsHeld).toBe(0);
    expect(walletAfter.aiBudgetPaiseHeld).toBe(0);

    const usageRes = await pool.query<{ was_estimated: boolean; cost_paise: string }>(
      `SELECT was_estimated, cost_paise FROM ai_usage_ledger WHERE reservation_id = $1::uuid`,
      [streamOutcome.reservationId],
    );
    expect(usageRes.rows).toHaveLength(1);
    expect(usageRes.rows[0].was_estimated).toBe(true);
    expect(Number(usageRes.rows[0].cost_paise)).toBe(streamOutcome.costPaise);

    const resvStatus = await pool.query<{ status: string }>(
      `SELECT status FROM credit_reservations WHERE id = $1::uuid`,
      [streamOutcome.reservationId],
    );
    expect(resvStatus.rows[0]?.status).toBe('SETTLED');
    },
    25_000,
  );

  // =========================================================================
  // TEST 5: Prepay Depletion Test (402/Quota -> Release Hold + 503 + Admin Alert)
  // =========================================================================
  it(
    '5. Prepay depletion: mocked Gemini 402/quota error releases user credit (0 loss), returns 503, and triggers admin alert webhook',
    async () => {
    const userId = makeTestUserId('prepay');

    await walletStore.grantRazorpayCredits({
      eventId: `evt_prepay_${crypto.randomUUID()}`,
      paymentId: `pay_prepay_${crypto.randomUUID()}`,
      orderId: `order_prepay_${crypto.randomUUID()}`,
      subscriptionId: null,
      userId,
      planKey: 'launch_pass',
      amountPaise: 199_900,
      scans: 10,
      fixUnlocks: 500,
      chats: 50,
      budgetPaise: 30_000,
      periodEnd: null,
    });

    const depletedGemini: GeminiClientAdapter = {
      async generateContent() {
        const err = new Error('HTTP 402: RESOURCE_EXHAUSTED — Google Prepay billing balance depleted') as Error & {
          status: number;
        };
        err.status = 402;
        throw err;
      },
      async generateContentStream() {
        throw new Error('Unused');
      },
    };

    const capturedAlerts: AdminAlertPayload[] = [];
    const alertDispatcher: AdminAlertDispatcher = {
      async send(payload) {
        capturedAlerts.push(payload);
        return true;
      },
    };

    const spendGuard = new SpendAndRateGuard({ globalMaxDailyAiPaise: 1_000_000 });

    let caught: unknown = null;
    try {
      await runMeteredAuditSession({
        userId,
        auditId: 'audit-prepay-depleted',
        idempotencyKey: `idem-prepay-${crypto.randomUUID()}`,
        deps: { walletStore, spendGuard, geminiClient: depletedGemini, alertDispatcher },
        runPasses: async ({ meteredCall }) => {
          await meteredCall({
            featureTag: 'pass_b_review',
            modelTier: 'reasoning',
            prompt: 'Review auth logic',
            maxOutputTokens: 1024,
          });
        },
      });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(PrepayExhaustedError);
    expect((caught as PrepayExhaustedError).statusCode).toBe(503);

    // User lost ZERO credits and ZERO budget
    const walletAfter = await walletStore.getWalletSummary(userId);
    expect(walletAfter.scansPosted).toBe(10);
    expect(walletAfter.scansHeld).toBe(0);
    expect(walletAfter.scansAvailable).toBe(10);
    expect(walletAfter.aiBudgetPaiseHeld).toBe(0);

    // Admin alert webhook fired with exact urgent prepay message
    expect(capturedAlerts).toHaveLength(1);
    expect(capturedAlerts[0].severity).toBe('URGENT');
    expect(capturedAlerts[0].message).toContain(
      'URGENT: CodeCherry Google Prepay balance exhausted — manual refill needed.',
    );
    },
    25_000,
  );

  // =========================================================================
  // TEST 6: Razorpay Webhook Replay & Forgery Test
  // =========================================================================
  it(
    '6. Webhook replay & forgery: invalid Razorpay signature returns 400, and replaying same x-razorpay-event-id grants credits strictly ONCE',
    async () => {
    const userId = makeTestUserId('webhook');
    const webhookSecret = 'whsec_test_codecherry_super_secret_key';
    const eventId = `evt_rzp_replay_${crypto.randomUUID()}`;
    const paymentId = `pay_rzp_replay_${crypto.randomUUID()}`;

    const rawBody = JSON.stringify({
      event: 'payment.captured',
      payload: {
        payment: {
          entity: {
            id: paymentId,
            order_id: `order_${crypto.randomUUID()}`,
            amount: 199_900,
            currency: 'INR',
            status: 'captured',
            notes: {
              user_id: userId,
              plan_key: 'launch_pass',
            },
          },
        },
      },
    });

    // 6a. Forged signature -> HTTP 400
    const forged = await handleRazorpayWebhookEvent({
      rawBody,
      signatureHeader: '0000000000000000000000000000000000000000000000000000000000000000',
      eventIdHeader: eventId,
      webhookSecret,
      walletStore,
    });
    expect(forged.statusCode).toBe(400);

    // 6b. Valid HMAC-SHA256 signature -> HTTP 200 & grants Launch Pass credits ONCE
    const validSig = signRazorpayBody(rawBody, webhookSecret);
    const first = await handleRazorpayWebhookEvent({
      rawBody,
      signatureHeader: validSig,
      eventIdHeader: eventId,
      webhookSecret,
      walletStore,
    });
    expect(first.statusCode).toBe(200);
    expect(first.body.duplicate).toBe(false);

    // 6c. Replay exact same x-razorpay-event-id -> HTTP 200 idempotently, duplicate: true, zero extra credits
    const replay = await handleRazorpayWebhookEvent({
      rawBody,
      signatureHeader: validSig,
      eventIdHeader: eventId,
      webhookSecret,
      walletStore,
    });
    expect(replay.statusCode).toBe(200);
    expect(replay.body.duplicate).toBe(true);

    const walletAfter = await walletStore.getWalletSummary(userId);
    expect(walletAfter.plan).toBe('launch_pass');
    expect(walletAfter.scansPosted).toBe(10); // Strictly 10, NOT 20!
    expect(walletAfter.chatsPosted).toBe(53); // 3 free starter + 50 launch_pass
    expect(walletAfter.aiBudgetPaisePosted).toBe(30_500); // 500 free starter + 30,000 launch_pass
    },
    25_000,
  );

  // =========================================================================
  // TEST 7: Rate Card Integer Paise Precision Test
  // =========================================================================
  it('7. Rate card precision: integer paise calculation separates input, cached input, and output tokens with zero floating-point drift', () => {
    expect(CURRENT_RATE_CARD_VERSION).toBe('2026-12-v1');

    // Exact 1M tokens on gemini-2.5-flash-lite:
    // input: 1000 paise/1M, cached: 250 paise/1M, output: 4000 paise/1M
    const liteRate = MODEL_RATE_CARD['gemini-2.5-flash-lite'];
    expect(
      calculateCostPaise({
        model: 'gemini-2.5-flash-lite',
        inputTokens: 1_000_000,
        cachedInputTokens: 0,
        outputTokens: 0,
      }),
    ).toBe(liteRate.inputPaisePer1M);

    expect(
      calculateCostPaise({
        model: 'gemini-2.5-flash-lite',
        inputTokens: 0,
        cachedInputTokens: 1_000_000,
        outputTokens: 0,
      }),
    ).toBe(liteRate.cachedInputPaisePer1M);

    expect(
      calculateCostPaise({
        model: 'gemini-2.5-flash-lite',
        inputTokens: 0,
        cachedInputTokens: 0,
        outputTokens: 1_000_000,
      }),
    ).toBe(liteRate.outputPaisePer1M);

    // Sub-paise usage MUST Math.ceil to 1 paise (never round down to 0)
    expect(
      calculateCostPaise({
        model: 'gemini-2.5-flash-lite',
        inputTokens: 1,
        cachedInputTokens: 0,
        outputTokens: 0,
      }),
    ).toBe(1);

    // Zero tokens -> exactly 0 paise
    expect(
      calculateCostPaise({
        model: 'gemini-2.5-pro',
        inputTokens: 0,
        cachedInputTokens: 0,
        outputTokens: 0,
      }),
    ).toBe(0);

    // Mixed usage with cached discount on gemini-2.5-flash (3000 / 750 / 25000 per 1M):
    // 100,000 uncached input = 300 paise
    // 200,000 cached input = 150 paise
    // 40,000 output = 1000 paise
    // Exact integer total = 1450 paise (zero float drift)
    expect(
      calculateCostPaise({
        model: 'gemini-2.5-flash',
        inputTokens: 100_000,
        cachedInputTokens: 200_000,
        outputTokens: 40_000,
      }),
    ).toBe(1450);

    // Normalization splits promptTokenCount into uncached vs cached without double-counting
    const normalized = normalizeGeminiUsageMetadata({
      promptTokenCount: 10_000,
      cachedContentTokenCount: 6_000,
      candidatesTokenCount: 1_500,
      thoughtsTokenCount: 500,
    });
    expect(normalized).toEqual({
      inputTokens: 4_000,
      cachedInputTokens: 6_000,
      outputTokens: 2_000,
    });
  });

  // =========================================================================
  // TEST 8: Reconcile Route GET & POST Auth, Fail-Closed & Compact Payload
  // =========================================================================
  it(
    '8. Reconcile route: GET and POST fail closed (500) when CRON_SECRET unset, return 401 for missing/wrong tokens (incl. mismatched lengths), and return 200 compact counts for valid CRON_SECRET',
    async () => {
      const originalCronSecret = process.env.CRON_SECRET;
      const testSecret = 'test_cron_secret_codecherry_2026_exact_len!';

      try {
        // 8a. Fail closed when CRON_SECRET is unset
        delete process.env.CRON_SECRET;
        for (const method of ['GET', 'POST'] as const) {
          const res = await invokeBillingHandler({
            method,
            url: '/api/internal/cron/reconcile',
            headers: { Authorization: `Bearer ${testSecret}` },
          });
          expect(res.statusCode).toBe(500);
          expect(res.headers['cache-control']).toBe('no-store');
          expect(JSON.stringify(res.body)).not.toContain('CRON_SECRET');
        }

        // 8b. Fail closed when CRON_SECRET is empty/whitespace
        process.env.CRON_SECRET = '   ';
        for (const method of ['GET', 'POST'] as const) {
          const res = await invokeBillingHandler({
            method,
            url: '/api/internal/cron/reconcile',
            headers: { Authorization: 'Bearer    ' },
          });
          expect(res.statusCode).toBe(500);
        }

        // 8c. Set real secret -> reject missing, malformed, shorter, longer, and same-length wrong tokens with 401
        process.env.CRON_SECRET = testSecret;
        const sameLengthWrong = `X${testSecret.slice(1)}`;
        const badHeaders: Array<Record<string, string>> = [
          {},
          { Authorization: `Basic ${testSecret}` },
          { Authorization: 'Bearer ' },
          { Authorization: 'Bearer short' },
          { Authorization: `Bearer ${testSecret}_extra_bytes_longer` },
          { Authorization: `Bearer ${sameLengthWrong}` },
        ];

        for (const method of ['GET', 'POST'] as const) {
          for (const headers of badHeaders) {
            const res = await invokeBillingHandler({
              method,
              url: '/api/internal/cron/reconcile',
              headers,
            });
            expect(res.statusCode).toBe(401);
            expect(res.headers['cache-control']).toBe('no-store');
          }
        }

        // 8d. Valid CRON_SECRET on both GET and POST -> 200 compact counts-only summary
        for (const method of ['GET', 'POST'] as const) {
          const res = await invokeBillingHandler({
            method,
            url: '/api/internal/cron/reconcile',
            headers: { Authorization: `Bearer ${testSecret}` },
          });
          expect(res.statusCode).toBe(200);
          expect(res.headers['cache-control']).toBe('no-store');
          expect(res.body.ok).toBe(true);
          expect(typeof res.body.reapedCount).toBe('number');
          expect(typeof res.body.freedCredits).toBe('number');
          expect(typeof res.body.freedBudgetPaise).toBe('number');
          expect(typeof res.body.ledgerMismatchCount).toBe('number');
          expect(typeof res.body.anomalyCount).toBe('number');
          expect(typeof res.body.revenuePaise).toBe('number');
          expect(typeof res.body.aiCostPaise).toBe('number');
          expect(typeof res.body.netMarginPaise).toBe('number');
          expect(typeof res.body.grossMarginPercent).toBe('number');
          // Must not leak per-user arrays, secrets, or stack traces
          expect(res.body.mismatches).toBeUndefined();
          expect(res.body.topSpenders).toBeUndefined();
          expect(JSON.stringify(res.body)).not.toContain(testSecret);
        }
      } finally {
        if (originalCronSecret === undefined) {
          delete process.env.CRON_SECRET;
        } else {
          process.env.CRON_SECRET = originalCronSecret;
        }
      }
    },
    30_000,
  );

  // =========================================================================
  // TEST 9: Lazy Per-User Stale-Hold Cleanup Inside reserve_credits()
  // =========================================================================
  it(
    '9. Lazy stale-hold cleanup: user whose last credit is stuck in an expired RESERVED hold can reserve again immediately without running cron',
    async () => {
      const userA = makeTestUserId('lazy_a');
      const userB = makeTestUserId('lazy_b');

      // Give both User A and User B exactly 1 scan credit + ₹40 budget
      for (const uid of [userA, userB]) {
        const granted = await walletStore.grantRazorpayCredits({
          eventId: `evt_lazy_${crypto.randomUUID()}`,
          paymentId: `pay_lazy_${crypto.randomUUID()}`,
          orderId: `order_lazy_${crypto.randomUUID()}`,
          subscriptionId: null,
          userId: uid,
          planKey: 'topup_pack',
          amountPaise: 49900,
          scans: 1,
          fixUnlocks: 0,
          chats: 0,
          budgetPaise: 4000,
          periodEnd: null,
        });
        expect(granted.ok).toBe(true);
      }

      // Reserve the ONLY scan credit for both users
      const oldHoldA = await walletStore.reserveCredits({
        userId: userA,
        idempotencyKey: `idem-lazy-a-old-${crypto.randomUUID()}`,
        auditId: 'audit-lazy-a-old',
        creditType: 'scan',
        creditsNeeded: 1,
        budgetPaiseHold: 3500,
      });
      const oldHoldB = await walletStore.reserveCredits({
        userId: userB,
        idempotencyKey: `idem-lazy-b-old-${crypto.randomUUID()}`,
        auditId: 'audit-lazy-b-old',
        creditType: 'scan',
        creditsNeeded: 1,
        budgetPaiseHold: 3500,
      });
      expect(oldHoldA.ok).toBe(true);
      expect(oldHoldB.ok).toBe(true);

      // Simulate expired holds from crashed workers (do NOT call reap_stale_reservations)
      await pool.query(
        `UPDATE credit_reservations
         SET expires_at = NOW() - INTERVAL '20 minutes'
         WHERE id = ANY($1::uuid[])`,
        [[oldHoldA.reservationId, oldHoldB.reservationId]],
      );

      // User A immediately reserves again with a NEW idempotency_key — NO cron executed!
      const retryKey = `idem-lazy-a-new-${crypto.randomUUID()}`;
      const newHoldA = await walletStore.reserveCredits({
        userId: userA,
        idempotencyKey: retryKey,
        auditId: 'audit-lazy-a-new',
        creditType: 'scan',
        creditsNeeded: 1,
        budgetPaiseHold: 3500,
      });
      expect(newHoldA.ok).toBe(true);
      expect(newHoldA.reason).toBe('reserved');
      expect(newHoldA.reservationId).not.toBe(oldHoldA.reservationId);

      // Old expired row for User A is now EXPIRED with closed_at set & actual_cost_paise = 0
      const oldARow = await pool.query<{ status: string; actual_cost_paise: string | null; closed_at: Date | null }>(
        `SELECT status, actual_cost_paise, closed_at FROM credit_reservations WHERE id = $1::uuid`,
        [oldHoldA.reservationId],
      );
      expect(oldARow.rows[0]?.status).toBe('EXPIRED');
      expect(Number(oldARow.rows[0]?.actual_cost_paise)).toBe(0);
      expect(oldARow.rows[0]?.closed_at).not.toBeNull();

      // Posted balance for User A MUST remain 1 (unreleased hold never deducted posted), only the new hold is active
      const walletA = await walletStore.getWalletSummary(userA);
      expect(walletA.scansPosted).toBe(1);
      expect(walletA.scansHeld).toBe(1);
      expect(walletA.scansAvailable).toBe(0);
      expect(walletA.aiBudgetPaiseHeld).toBe(3500);

      // User B's expired hold was NOT touched by User A's per-user lazy cleanup
      const oldBRow = await pool.query<{ status: string }>(
        `SELECT status FROM credit_reservations WHERE id = $1::uuid`,
        [oldHoldB.reservationId],
      );
      expect(oldBRow.rows[0]?.status).toBe('RESERVED');

      // Re-reserving with the SAME idempotency_key after expiration also succeeds cleanly
      await pool.query(
        `UPDATE credit_reservations
         SET expires_at = NOW() - INTERVAL '20 minutes'
         WHERE id = $1::uuid`,
        [newHoldA.reservationId],
      );
      const sameKeyRes = await walletStore.reserveCredits({
        userId: userA,
        idempotencyKey: retryKey,
        auditId: 'audit-lazy-a-new',
        creditType: 'scan',
        creditsNeeded: 1,
        budgetPaiseHold: 3500,
      });
      expect(sameKeyRes.ok).toBe(true);
      expect(sameKeyRes.reservationId).toBe(newHoldA.reservationId);
      expect(sameKeyRes.reason).toBe('re_reserved_after_release');

      const walletAAfterSameKey = await walletStore.getWalletSummary(userA);
      expect(walletAAfterSameKey.scansPosted).toBe(1);
      expect(walletAAfterSameKey.scansHeld).toBe(1);
      expect(walletAAfterSameKey.aiBudgetPaiseHeld).toBe(3500);

      // Confirm global sweep reap_stale_reservations() remains intact and clears User B's hold
      const sweep = await walletStore.reapStaleReservations();
      expect(sweep.reapedCount).toBeGreaterThanOrEqual(1);
      const oldBAfterSweep = await pool.query<{ status: string }>(
        `SELECT status FROM credit_reservations WHERE id = $1::uuid`,
        [oldHoldB.reservationId],
      );
      expect(oldBAfterSweep.rows[0]?.status).toBe('EXPIRED');
    },
    30_000,
  );
});
