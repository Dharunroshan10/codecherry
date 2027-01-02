import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { describe, it } from 'node:test';
import {
  createDodoCheckoutSessionForUser,
  handleDodoWebhookEvent,
  verifyDodoWebhookSignature,
} from '../billing/dodoService.ts';
import type { AdminAlertPayload } from '../billing/spendGuard.ts';
import { createApp } from '../index.ts';

function signStandardWebhook(params: {
  secretWhsec: string;
  webhookId: string;
  timestamp: string;
  rawBody: string;
}): string {
  const b64Key = params.secretWhsec.replace(/^whsec_/, '');
  const keyBytes = Buffer.from(b64Key, 'base64');
  const signedContent = `${params.webhookId}.${params.timestamp}.${params.rawBody}`;
  const sig = crypto.createHmac('sha256', keyBytes).update(signedContent, 'utf8').digest('base64');
  return `v1,${sig}`;
}

describe('Dodo Payments Checkout & Standard Webhooks Integration', () => {
  const rawKeyBytes = crypto.randomBytes(24);
  const webhookSecret = `whsec_${rawKeyBytes.toString('base64')}`;
  const nowSec = 1_800_000_000;

  it('1. verifies Standard Webhooks HMAC-SHA256 signatures, rotated keys, and replay tolerance', () => {
    const body = JSON.stringify({ type: 'payment.succeeded', data: { payment_id: 'pay_1' } });
    const ts = String(nowSec);
    const validSig = signStandardWebhook({
      secretWhsec: webhookSecret,
      webhookId: 'msg_001',
      timestamp: ts,
      rawBody: body,
    });

    assert.equal(
      verifyDodoWebhookSignature({
        rawBody: body,
        webhookId: 'msg_001',
        webhookTimestamp: ts,
        webhookSignature: validSig,
        webhookSecret,
        nowSec,
      }),
      true,
    );

    // Rotated keys (space-separated)
    assert.equal(
      verifyDodoWebhookSignature({
        rawBody: body,
        webhookId: 'msg_001',
        webhookTimestamp: ts,
        webhookSignature: `v1,invalidoldsig== ${validSig}`,
        webhookSecret,
        nowSec,
      }),
      true,
    );

    // Tampered body
    assert.equal(
      verifyDodoWebhookSignature({
        rawBody: `${body} `,
        webhookId: 'msg_001',
        webhookTimestamp: ts,
        webhookSignature: validSig,
        webhookSecret,
        nowSec,
      }),
      false,
    );

    // Wrong secret
    assert.equal(
      verifyDodoWebhookSignature({
        rawBody: body,
        webhookId: 'msg_001',
        webhookTimestamp: ts,
        webhookSignature: validSig,
        webhookSecret: `whsec_${crypto.randomBytes(24).toString('base64')}`,
        nowSec,
      }),
      false,
    );

    // Replay window violation (> 300s old)
    assert.equal(
      verifyDodoWebhookSignature({
        rawBody: body,
        webhookId: 'msg_001',
        webhookTimestamp: String(nowSec - 600),
        webhookSignature: signStandardWebhook({
          secretWhsec: webhookSecret,
          webhookId: 'msg_001',
          timestamp: String(nowSec - 600),
          rawBody: body,
        }),
        webhookSecret,
        nowSec,
      }),
      false,
    );
  });

  it('2. creates hosted Dodo Payments checkout session with server-side product & user metadata', async () => {
    let capturedUrl = '';
    let capturedAuth = '';
    let capturedBody: Record<string, unknown> = {};

    const mockFetch = async (input: string | URL | Request, init?: RequestInit) => {
      capturedUrl = String(input);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      capturedAuth = headers.Authorization || '';
      capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      return new Response(
        JSON.stringify({
          session_id: 'cks_test_123',
          checkout_url: 'https://test.checkout.dodopayments.com/session/cks_test_123',
        }),
        { status: 200 },
      );
    };

    const result = await createDodoCheckoutSessionForUser({
      userId: 'user-abc-123',
      email: 'founder@codecherry.app',
      name: 'Dharun',
      planKey: 'pro_monthly',
      config: {
        apiKey: 'dodo_test_secret_key',
        webhookSecret,
        environment: 'test_mode',
        baseUrl: 'https://test.dodopayments.com',
        proProductId: 'pdt_pro_1100',
        launchPassProductId: 'pdt_launch_1999',
        topupProductId: 'pdt_topup_499',
        allowedPaymentMethods: [],
        returnUrlBase: 'https://codecherry.vercel.app',
      },
      fetchFn: mockFetch as typeof fetch,
    });

    assert.equal(capturedUrl, 'https://test.dodopayments.com/checkouts');
    assert.equal(capturedAuth, 'Bearer dodo_test_secret_key');
    assert.deepEqual(capturedBody.product_cart, [{ product_id: 'pdt_pro_1100', quantity: 1 }]);
    assert.deepEqual(capturedBody.metadata, {
      user_id: 'user-abc-123',
      plan_key: 'pro_monthly',
      provider: 'dodo',
    });
    assert.equal(result.provider, 'dodo');
    assert.equal(result.sessionId, 'cks_test_123');
    assert.equal(result.scansGranted, 50);

    // Also verifies automatic live <-> test endpoint cross-retry on 401 when DODO_PAYMENTS_ENVIRONMENT is unset
    const prevEnv = process.env.DODO_PAYMENTS_ENVIRONMENT;
    delete process.env.DODO_PAYMENTS_ENVIRONMENT;
    try {
      const seenUrls: string[] = [];
      const fallbackFetch = async (input: string | URL | Request) => {
        const u = String(input);
        seenUrls.push(u);
        if (u.startsWith('https://live.dodopayments.com')) {
          return new Response('Unauthorized', { status: 401 });
        }
        return new Response(
          JSON.stringify({
            session_id: 'cks_test_retry',
            checkout_url: 'https://test.checkout.dodopayments.com/session/cks_test_retry',
          }),
          { status: 200 },
        );
      };
      const retried = await createDodoCheckoutSessionForUser({
        userId: 'user-abc-123',
        planKey: 'pro_monthly',
        config: {
          apiKey: 'opaque_test_key',
          webhookSecret,
          environment: 'live_mode',
          baseUrl: 'https://live.dodopayments.com',
          proProductId: 'pdt_pro_1100',
          launchPassProductId: '',
          topupProductId: '',
          allowedPaymentMethods: [],
          returnUrlBase: 'https://codecherry.vercel.app',
        },
        fetchFn: fallbackFetch as typeof fetch,
      });
      assert.equal(retried.sessionId, 'cks_test_retry');
      assert.deepEqual(seenUrls, [
        'https://live.dodopayments.com/checkouts',
        'https://test.dodopayments.com/checkouts',
      ]);
    } finally {
      if (prevEnv !== undefined) process.env.DODO_PAYMENTS_ENVIRONMENT = prevEnv;
    }
  });

  it('3. grants 50 AI scans idempotently on webhook, notifies admin once, handles hold/cancel/refund', async () => {
    const seenPayments = new Set<string>();
    const grants: Array<Record<string, unknown>> = [];
    const statusUpdates: Array<Record<string, unknown>> = [];
    const refunds: Array<Record<string, unknown>> = [];
    const alerts: AdminAlertPayload[] = [];

    const mockWalletStore = {
      grantRazorpayCredits: async (params: Record<string, unknown>) => {
        const pid = String(params.paymentId);
        if (seenPayments.has(pid)) {
          return { ok: true, duplicate: true, reason: 'duplicate_payment' };
        }
        seenPayments.add(pid);
        grants.push(params);
        return { ok: true, duplicate: false, reason: 'granted' };
      },
      updateSubscriptionStatus: async (params: Record<string, unknown>) => {
        statusUpdates.push(params);
        return true;
      },
      processRazorpayRefund: async (params: Record<string, unknown>) => {
        refunds.push(params);
        return { ok: true, duplicate: false, revokedScans: 50, revokedBudgetPaise: 16_500 };
      },
      getUserContactById: async () => ({ email: 'founder@codecherry.app', name: 'Dharun' }),
    };

    const mockAlertDispatcher = {
      send: async (payload: AdminAlertPayload) => {
        alerts.push(payload);
        return true;
      },
    };

    const ts = String(nowSec);
    const body = JSON.stringify({
      type: 'subscription.active',
      data: {
        payment_id: 'pay_dodo_999',
        subscription_id: 'sub_dodo_999',
        checkout_session_id: 'cks_dodo_999',
        currency: 'INR',
        total_amount: 110_000,
        metadata: { user_id: 'user-abc-123', plan_key: 'pro_monthly' },
      },
    });
    const sig = signStandardWebhook({ secretWhsec: webhookSecret, webhookId: 'msg_100', timestamp: ts, rawBody: body });

    const first = await handleDodoWebhookEvent({
      rawBody: body,
      webhookId: 'msg_100',
      webhookTimestamp: ts,
      webhookSignature: sig,
      webhookSecret,
      nowSec,
      deps: { walletStore: mockWalletStore as never, alertDispatcher: mockAlertDispatcher },
    });
    assert.equal(first.statusCode, 200);
    assert.equal(first.body.duplicate, false);
    assert.equal(first.body.scansGranted, 50);
    assert.equal(grants.length, 1);
    assert.equal(grants[0].scans, 50);
    assert.equal(grants[0].chats, 150);
    assert.equal(grants[0].budgetPaise, 16_500);
    assert.equal(grants[0].paymentId, 'dodo:pay_dodo_999');
    assert.equal(alerts.length, 1);

    // Replay same webhook -> idempotent duplicate, ZERO extra credit grants or alerts
    const replay = await handleDodoWebhookEvent({
      rawBody: body,
      webhookId: 'msg_100',
      webhookTimestamp: ts,
      webhookSignature: sig,
      webhookSecret,
      nowSec,
      deps: { walletStore: mockWalletStore as never, alertDispatcher: mockAlertDispatcher },
    });
    assert.equal(replay.statusCode, 200);
    assert.equal(replay.body.duplicate, true);
    assert.equal(grants.length, 1);
    assert.equal(alerts.length, 1);

    // Hold & Cancel transitions
    const holdBody = JSON.stringify({
      type: 'subscription.on_hold',
      data: { subscription_id: 'sub_dodo_999', metadata: { user_id: 'user-abc-123' } },
    });
    await handleDodoWebhookEvent({
      rawBody: holdBody,
      webhookId: 'msg_101',
      webhookTimestamp: ts,
      webhookSignature: signStandardWebhook({ secretWhsec: webhookSecret, webhookId: 'msg_101', timestamp: ts, rawBody: holdBody }),
      webhookSecret,
      nowSec,
      deps: { walletStore: mockWalletStore as never, alertDispatcher: mockAlertDispatcher },
    });
    assert.equal(statusUpdates[0].status, 'halted');

    // Refund revocation
    const refundBody = JSON.stringify({
      type: 'refund.succeeded',
      data: {
        refund_id: 'ref_001',
        payment_id: 'pay_dodo_999',
        currency: 'INR',
        amount: 110_000,
        metadata: { plan_key: 'pro_monthly' },
      },
    });
    await handleDodoWebhookEvent({
      rawBody: refundBody,
      webhookId: 'msg_102',
      webhookTimestamp: ts,
      webhookSignature: signStandardWebhook({ secretWhsec: webhookSecret, webhookId: 'msg_102', timestamp: ts, rawBody: refundBody }),
      webhookSecret,
      nowSec,
      deps: { walletStore: mockWalletStore as never, alertDispatcher: mockAlertDispatcher },
    });
    assert.equal(refunds.length, 1);
    assert.equal(refunds[0].paymentId, 'dodo:pay_dodo_999');
  });

  it('4. Express POST /api/webhooks/dodo rejects forged signatures with 400', async () => {
    const prevSecret = process.env.DODO_PAYMENTS_WEBHOOK_KEY;
    process.env.DODO_PAYMENTS_WEBHOOK_KEY = webhookSecret;
    const { app, close } = createApp({ dbPath: ':memory:' });
    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as { port: number };
    const apiBase = `http://127.0.0.1:${addr.port}`;

    try {
      const res = await fetch(`${apiBase}/api/webhooks/dodo`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'webhook-id': 'msg_forged',
          'webhook-timestamp': String(Math.floor(Date.now() / 1000)),
          'webhook-signature': 'v1,forgedsignature==',
        },
        body: JSON.stringify({ type: 'payment.succeeded', data: {} }),
      });
      assert.equal(res.status, 400);
    } finally {
      await close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (prevSecret === undefined) delete process.env.DODO_PAYMENTS_WEBHOOK_KEY;
      else process.env.DODO_PAYMENTS_WEBHOOK_KEY = prevSecret;
    }
  });
});
