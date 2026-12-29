import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { createApp, type CreatedAuditServer } from '../index.ts';
import { signAuthJwt } from '../security/authz.ts';

let created: CreatedAuditServer;
let server: http.Server;
let apiBase: string;
let tempRoot: string;
let targetServer: http.Server;
let targetUrl: string;
const WEBHOOK_SECRET = 'test_billing_hmac_secret_xyz';
const savedLlmEnv: Record<string, string | undefined> = {};

before(async () => {
  for (const k of ['ANTHROPIC_API_KEY', 'GOOGLE_API_KEY', 'OPENAI_API_KEY', 'NVIDIA_API_KEY']) {
    savedLlmEnv[k] = process.env[k];
    delete process.env[k];
  }
  process.env.BILLING_WEBHOOK_SECRET = WEBHOOK_SECRET;
  process.env.MAX_DAILY_AI_REQUESTS = '50';
  tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'codecherry-prod-test-'));

  targetServer = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html><body><script>const k="AKIA1234567890ABCDEF";</script></body></html>');
  });
  await new Promise<void>((r) => targetServer.listen(0, '127.0.0.1', r));
  targetUrl = `http://127.0.0.1:${(targetServer.address() as { port: number }).port}`;

  created = createApp({
    dbPath: path.join(tempRoot, 'prod-api.sqlite'),
    allowLoopbackForTest: true,
  });
  aliceJwt = signAuthJwt({ sub: 'founder_alice' });
  brokeJwt = signAuthJwt({ sub: 'broke_user' });
  server = created.app.listen(0, '127.0.0.1');
  await new Promise<void>((r) => server.once('listening', r));
  apiBase = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
});

after(async () => {
  for (const [k, v] of Object.entries(savedLlmEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  server?.close();
  targetServer?.close();
  await created?.close();
  await fs.rm(tempRoot, { recursive: true, force: true }).catch(() => undefined);
});

let aliceJwt = '';
let brokeJwt = '';

async function waitForSseComplete(eventsUrl: string) {
  const res = await fetch(`${apiBase}${eventsUrl}`, {
    headers: { Authorization: `Bearer ${aliceJwt}` },
  });
  assert.equal(res.status, 200);
  const text = await res.text();
  const events = text
    .split(/\r?\n/)
    .filter((l) => l.startsWith('data: '))
    .map((l) => JSON.parse(l.slice(6)));
  const done = events.find((e) => e.type === 'complete' && e.report);
  assert.ok(done, 'Expected SSE complete event');
  return { events, report: done.report };
}

test('1. Billing webhook verifies HMAC, grants credits idempotently & blocks duplicates', async () => {
  const payload = {
    external_payment_id: 'pay_stripe_001',
    user_id: 'founder_alice',
    credits: 5,
    plan_tier: 'paid',
  };
  const raw = JSON.stringify(payload);

  // Bad signature rejected
  const badRes = await fetch(`${apiBase}/api/webhooks/billing`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-billing-signature': 'bad_sig' },
    body: raw,
  });
  assert.equal(badRes.status, 401);

  // Valid signature succeeds
  const sig = crypto.createHmac('sha256', WEBHOOK_SECRET).update(raw).digest('hex');
  const okRes = await fetch(`${apiBase}/api/webhooks/billing`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-billing-signature': sig },
    body: raw,
  });
  assert.equal(okRes.status, 200);
  const okBody = (await okRes.json()) as { granted: boolean; duplicate: boolean; balance: number };
  assert.equal(okBody.granted, true);
  assert.equal(okBody.duplicate, false);
  assert.equal(okBody.balance, 5);

  // Replaying same external_payment_id is idempotent
  const dupRes = await fetch(`${apiBase}/api/webhooks/billing`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-billing-signature': sig },
    body: raw,
  });
  assert.equal(dupRes.status, 200);
  const dupBody = (await dupRes.json()) as { granted: boolean; duplicate: boolean; balance: number };
  assert.equal(dupBody.granted, false);
  assert.equal(dupBody.duplicate, true);
  assert.equal(dupBody.balance, 5);
});

test('2. POST /api/audits enforces Idempotency-Key, reserves/consumes credits & hits $0 scan_cache', async () => {
  const idemKey = 'idem-alice-url-1';
  const startRes = await fetch(`${apiBase}/api/audits`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': idemKey,
      Authorization: `Bearer ${aliceJwt}`,
    },
    body: JSON.stringify({ url: targetUrl, depth: 'deep', lane: 'paid_audit' }),
  });
  assert.equal(startRes.status, 202);
  const started = (await startRes.json()) as {
    audit_id: string;
    queue_position: number;
    stream_url: string;
  };
  assert.ok(started.audit_id);
  assert.ok(started.queue_position >= 1);
  assert.ok(started.stream_url.includes('/events'));

  // Replaying same Idempotency-Key returns same audit_id without double charging
  const replayRes = await fetch(`${apiBase}/api/audits`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': idemKey,
      Authorization: `Bearer ${aliceJwt}`,
    },
    body: JSON.stringify({ url: targetUrl, depth: 'deep', lane: 'paid_audit' }),
  });
  assert.equal(replayRes.status, 202);
  const replayed = (await replayRes.json()) as { audit_id: string };
  assert.equal(replayed.audit_id, started.audit_id);

  // Wait for SSE completion and confirm canonical stage names + credit consumed
  const { events } = await waitForSseComplete(started.stream_url);
  assert.ok(events.some((e) => e.stage === 'QUEUED'));
  assert.ok(events.some((e) => e.stage === 'COMPLETED'));

  const credRes = await fetch(`${apiBase}/api/credits`, {
    headers: { Authorization: `Bearer ${aliceJwt}` },
  });
  const cred = (await credRes.json()) as { account: { balance: number; reserved: number } };
  assert.equal(cred.account.balance, 4, 'Expected 1 credit deducted (5 -> 4)');
  assert.equal(cred.account.reserved, 0, 'Expected reserved lock released after completion');

  // Second audit with new Idempotency-Key hits scan_cache at $0 AI cost!
  const cacheRes = await fetch(`${apiBase}/api/audits`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': 'idem-alice-url-2',
      Authorization: `Bearer ${aliceJwt}`,
    },
    body: JSON.stringify({ url: targetUrl, depth: 'deep', lane: 'paid_audit' }),
  });
  assert.equal(cacheRes.status, 200);
  const cached = (await cacheRes.json()) as { status: string; cache_hit: boolean; ai_cost_usd: number };
  assert.equal(cached.status, 'COMPLETED');
  assert.equal(cached.cache_hit, true);
  assert.equal(cached.ai_cost_usd, 0);
});

test('3. WAITING_FOR_CREDITS triggered on 0-balance paid audit & GET /api/health/queues reports metrics', async () => {
  created.ledger.ensureUserAccount('broke_user', 0, 'paid');
  const failRes = await fetch(`${apiBase}/api/audits`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': 'idem-broke-1',
      Authorization: `Bearer ${brokeJwt}`,
    },
    body: JSON.stringify({ url: `${targetUrl}/fresh-uncached`, depth: 'deep', lane: 'paid_audit' }),
  });
  assert.equal(failRes.status, 402);
  const failBody = (await failRes.json()) as { status: string };
  assert.equal(failBody.status, 'WAITING_FOR_CREDITS');

  const qHealthRes = await fetch(`${apiBase}/api/health/queues`, {
    headers: { Authorization: `Bearer ${aliceJwt}` },
  });
  assert.equal(qHealthRes.status, 200);
  const qHealth = (await qHealthRes.json()) as {
    queues: Record<string, { concurrency: number }>;
    cache: { hits: number; hitRate: number };
    rateLimiter: { remainingDailyRequests: number; maxDailyRequests: number };
    waitingForCreditsCount: number;
  };
  assert.equal(qHealth.queues['audit-ingest'].concurrency, 8);
  assert.equal(qHealth.queues['audit-static-dast'].concurrency, 6);
  assert.ok(qHealth.queues['audit-llm-triage'].concurrency >= 4);
  assert.ok(qHealth.cache.hits >= 1);
  assert.equal(qHealth.waitingForCreditsCount, 1);
  assert.equal(qHealth.rateLimiter.maxDailyRequests, 50);
});
