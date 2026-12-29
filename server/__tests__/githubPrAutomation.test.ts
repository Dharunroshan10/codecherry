import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createApp, type CreatedAuditServer } from '../index.ts';
import { PR_SUMMARY_MARKER } from '../github/prComment.ts';

function signWebhook(raw: string, secret: string): string {
  return `sha256=${crypto.createHmac('sha256', secret).update(Buffer.from(raw, 'utf8')).digest('hex')}`;
}

function verifyRs256Jwt(authHeader: string | undefined, publicKeyPem: string, expectedAppId: string): boolean {
  if (!authHeader?.startsWith('Bearer ')) return false;
  const token = authHeader.slice(7);
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${parts[0]}.${parts[1]}`);
  if (!verifier.verify(publicKeyPem, Buffer.from(parts[2], 'base64url'))) return false;
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as { iss?: string };
  return payload.iss === expectedAppId;
}

describe('GitHub App PR Automation (webhooks, dedup, idempotent comments, Check Runs)', () => {
  const webhookSecret = 'test-gh-webhook-secret-9988';
  const appId = '987654';
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const privateKeyPem = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
  const publicKeyPem = publicKey.export({ type: 'pkcs1', format: 'pem' }).toString();
  // Test `\n`-escaped single-line env format
  const escapedPrivateKey = privateKeyPem.replace(/\n/g, '\\n');

  let tempDir = '';
  let ghServer: http.Server;
  let ghBaseUrl = '';
  let appServer: http.Server;
  let appBaseUrl = '';
  let instance: CreatedAuditServer;

  const savedKeys: Record<string, string | undefined> = {};

  // Fake GitHub API state
  let currentFilesBySha: Record<string, Array<{ filename: string; status: string; patch?: string; additions: number; deletions: number }>> = {};
  let fileContentsBySha: Record<string, Record<string, string>> = {};
  const postedSummaryComments: Array<{ id: number; body: string }> = [];
  const patchedSummaryComments: Array<{ id: number; body: string }> = [];
  const postedReviews: Array<{ commit_id: string; body: string; comments: Array<{ path: string; line: number; body: string }> }> = [];
  const checkRuns: Array<{ id: number; head_sha: string; status: string; conclusion?: string; title?: string; summary?: string }> = [];
  let tokenExchanges = 0;
  let jwtVerifiedCount = 0;
  let nextCommentId = 500;
  let nextCheckRunId = 900;

  before(async () => {
    for (const k of ['ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'GOOGLE_API_KEY', 'NVIDIA_API_KEY']) {
      savedKeys[k] = process.env[k];
      delete process.env[k];
    }

    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'codecherry-gh-test-'));

    // Spin up local fake GitHub API
    ghServer = http.createServer(async (req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const chunks: Buffer[] = [];
      for await (const ch of req) chunks.push(ch as Buffer);
      const rawBody = Buffer.concat(chunks).toString('utf8');
      const json = rawBody ? (JSON.parse(rawBody) as Record<string, any>) : {};

      const sendJson = (code: number, data: unknown) => {
        res.writeHead(code, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(data));
      };

      // POST /app/installations/:id/access_tokens
      if (req.method === 'POST' && /^\/app\/installations\/\d+\/access_tokens$/.test(url.pathname)) {
        if (verifyRs256Jwt(req.headers.authorization, publicKeyPem, appId)) jwtVerifiedCount++;
        else return sendJson(401, { message: 'Invalid App JWT' });
        tokenExchanges++;
        return sendJson(201, {
          token: `ghs_test_token_${tokenExchanges}`,
          expires_at: new Date(Date.now() + 3600_000).toISOString(),
        });
      }

      // Require installation token for repo routes
      if (!String(req.headers.authorization ?? '').startsWith('Bearer ghs_test_token_')) {
        return sendJson(401, { message: 'Missing installation token' });
      }

      // GET /repos/:owner/:repo/pulls/:num/files
      if (req.method === 'GET' && /^\/repos\/[^/]+\/[^/]+\/pulls\/\d+\/files$/.test(url.pathname)) {
        const files = currentFilesBySha['active'] ?? [];
        return sendJson(200, files);
      }

      // GET /repos/:owner/:repo/contents/:path?ref=...
      const contentMatch = req.method === 'GET' ? url.pathname.match(/^\/repos\/[^/]+\/[^/]+\/contents\/(.+)$/) : null;
      if (contentMatch) {
        const ref = url.searchParams.get('ref') ?? '';
        const filePath = contentMatch[1].split('/').map(decodeURIComponent).join('/');
        const text = fileContentsBySha[ref]?.[filePath];
        if (text === undefined) return sendJson(404, { message: 'Not Found' });
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(text);
        return;
      }

      // GET /repos/:owner/:repo/issues/:num/comments
      if (req.method === 'GET' && /^\/repos\/[^/]+\/[^/]+\/issues\/\d+\/comments$/.test(url.pathname)) {
        return sendJson(200, postedSummaryComments);
      }

      // POST /repos/:owner/:repo/issues/:num/comments
      if (req.method === 'POST' && /^\/repos\/[^/]+\/[^/]+\/issues\/\d+\/comments$/.test(url.pathname)) {
        const id = nextCommentId++;
        postedSummaryComments.push({ id, body: String(json.body ?? '') });
        return sendJson(201, { id });
      }

      // PATCH /repos/:owner/:repo/issues/comments/:id
      const patchCommentMatch = req.method === 'PATCH' ? url.pathname.match(/^\/repos\/[^/]+\/[^/]+\/issues\/comments\/(\d+)$/) : null;
      if (patchCommentMatch) {
        const id = Number(patchCommentMatch[1]);
        patchedSummaryComments.push({ id, body: String(json.body ?? '') });
        const existing = postedSummaryComments.find((c) => c.id === id);
        if (existing) existing.body = String(json.body ?? '');
        return sendJson(200, { id });
      }

      // POST /repos/:owner/:repo/pulls/:num/reviews
      if (req.method === 'POST' && /^\/repos\/[^/]+\/[^/]+\/pulls\/\d+\/reviews$/.test(url.pathname)) {
        postedReviews.push({
          commit_id: String(json.commit_id ?? ''),
          body: String(json.body ?? ''),
          comments: (json.comments as Array<{ path: string; line: number; body: string }>) ?? [],
        });
        return sendJson(200, { id: 777 });
      }

      // POST /repos/:owner/:repo/check-runs
      if (req.method === 'POST' && /^\/repos\/[^/]+\/[^/]+\/check-runs$/.test(url.pathname)) {
        const id = nextCheckRunId++;
        checkRuns.push({
          id,
          head_sha: String(json.head_sha ?? ''),
          status: String(json.status ?? ''),
          conclusion: json.conclusion ? String(json.conclusion) : undefined,
          title: json.output?.title ? String(json.output.title) : undefined,
          summary: json.output?.summary ? String(json.output.summary) : undefined,
        });
        return sendJson(201, { id });
      }

      // PATCH /repos/:owner/:repo/check-runs/:id
      const patchCheckMatch = req.method === 'PATCH' ? url.pathname.match(/^\/repos\/[^/]+\/[^/]+\/check-runs\/(\d+)$/) : null;
      if (patchCheckMatch) {
        const id = Number(patchCheckMatch[1]);
        const cr = checkRuns.find((c) => c.id === id);
        if (cr) {
          cr.status = String(json.status ?? cr.status);
          cr.conclusion = json.conclusion ? String(json.conclusion) : cr.conclusion;
          cr.title = json.output?.title ? String(json.output.title) : cr.title;
          cr.summary = json.output?.summary ? String(json.output.summary) : cr.summary;
        }
        return sendJson(200, { id });
      }

      sendJson(404, { message: `Unhandled route ${req.method} ${url.pathname}` });
    });

    await new Promise<void>((resolve) => ghServer.listen(0, '127.0.0.1', resolve));
    const ghAddr = ghServer.address() as { port: number };
    ghBaseUrl = `http://127.0.0.1:${ghAddr.port}`;

    instance = createApp({
      dbPath: path.join(tempDir, 'github-pr-test.sqlite'),
      allowLoopbackForTest: true,
      github: {
        appId,
        privateKey: escapedPrivateKey,
        webhookSecret,
        apiBaseUrl: ghBaseUrl,
        skipDrafts: true,
      },
    });

    appServer = instance.app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => appServer.once('listening', resolve));
    const appAddr = appServer.address() as { port: number };
    appBaseUrl = `http://127.0.0.1:${appAddr.port}`;
  });

  after(async () => {
    for (const [k, v] of Object.entries(savedKeys)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await instance.close();
    await new Promise<void>((resolve) => appServer.close(() => resolve()));
    await new Promise<void>((resolve) => ghServer.close(() => resolve()));
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  async function waitForPrRun(runId: string, timeoutMs = 10_000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const row = instance.githubStore.getRun(runId);
      if (row && (row.status === 'completed' || row.status === 'failed')) return row;
      await new Promise((r) => setTimeout(r, 40));
    }
    throw new Error(`Timed out waiting for PR run ${runId}`);
  }

  it('rejects invalid HMAC signatures with 401 and skips draft PRs', async () => {
    const body = JSON.stringify({ action: 'opened', pull_request: { draft: false } });
    const badRes = await fetch(`${appBaseUrl}/api/webhooks/github`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'pull_request',
        'X-Hub-Signature-256': 'sha256=0000000000000000000000000000000000000000000000000000000000000000',
      },
      body,
    });
    assert.equal(badRes.status, 401);

    const draftPayload = JSON.stringify({
      action: 'opened',
      installation: { id: 101, account: { login: 'acme', type: 'Organization' } },
      repository: { full_name: 'acme/bookwell', owner: { login: 'acme', type: 'Organization' } },
      pull_request: { number: 7, draft: true, head: { sha: 'aaaa111' }, base: { sha: 'base000' } },
    });
    const draftRes = await fetch(`${appBaseUrl}/api/webhooks/github`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'pull_request',
        'X-Hub-Signature-256': signWebhook(draftPayload, webhookSecret),
      },
      body: draftPayload,
    });
    assert.equal(draftRes.status, 200);
    const draftJson = (await draftRes.json()) as { skipped?: string };
    assert.equal(draftJson.skipped, 'draft');
    assert.equal(instance.githubStore.listRuns().length, 0);
  });

  it('scans opened PR, deduplicates identical head_sha, and PATCHes summary comment on push', async () => {
    const head1 = '1111111abcdef1234567890';
    const head2 = '2222222abcdef1234567890';

    const rlsSql = [
      'CREATE TABLE customers (id uuid PRIMARY KEY, email text);',
      'CREATE POLICY "open_read" ON customers FOR SELECT USING (true);',
    ].join('\n');

    const webhookTs = [
      "import { handleCheckout } from './billing';",
      "export async function stripeWebhook(req: any, res: any) {",
      "  const event = req.body;",
      "  if (event.type === 'checkout.session.completed') {",
      "    return handleCheckout(event.data);",
      "  }",
      "  return res.status(200).json({ ok: true });",
      "}",
    ].join('\n');

    const apiRouteTs = [
      "import { stripeWebhook } from '../stripe-webhook';",
      "export function POST(req: any, res: any) {",
      "  return stripeWebhook(req, res);",
      "}",
    ].join('\n');

    const rulesYaml = ['ignored_rules:', '  - debug-secret-log', 'guidance:', '  - Preserve Stripe idempotency keys'].join('\n');

    currentFilesBySha['active'] = [
      {
        filename: 'supabase/migrations/0003_rls.sql',
        status: 'added',
        additions: 2,
        deletions: 0,
        patch: '@@ -0,0 +1,2 @@\n+CREATE TABLE customers (id uuid PRIMARY KEY, email text);\n+CREATE POLICY "open_read" ON customers FOR SELECT USING (true);',
      },
      {
        filename: 'server/stripe-webhook.ts',
        status: 'added',
        additions: 8,
        deletions: 0,
        patch: '@@ -0,0 +1,8 @@\n' + webhookTs.split('\n').map((l) => `+${l}`).join('\n'),
      },
      {
        filename: 'server/api/stripeRoute.ts',
        status: 'added',
        additions: 4,
        deletions: 0,
        patch: '@@ -0,0 +1,4 @@\n' + apiRouteTs.split('\n').map((l) => `+${l}`).join('\n'),
      },
      // Should be skipped strictly (lockfile + dist)
      { filename: 'package-lock.json', status: 'modified', additions: 500, deletions: 10 },
      { filename: 'dist/bundle.js', status: 'modified', additions: 200, deletions: 0 },
    ];

    fileContentsBySha[head1] = {
      'supabase/migrations/0003_rls.sql': rlsSql,
      'server/stripe-webhook.ts': webhookTs,
      'server/api/stripeRoute.ts': apiRouteTs,
      '.auditrules.yaml': rulesYaml,
    };

    const openedPayload = JSON.stringify({
      action: 'opened',
      installation: { id: 42, account: { login: 'acme', type: 'Organization' } },
      repository: { full_name: 'acme/bookwell', owner: { login: 'acme', type: 'Organization' } },
      pull_request: {
        number: 12,
        draft: false,
        title: 'Add customer RLS migration and Stripe webhook',
        head: { sha: head1 },
        base: { sha: 'base999' },
      },
    });

    // 1. Opened webhook returns 202 and queues scan
    const res1 = await fetch(`${appBaseUrl}/api/webhooks/github`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'pull_request',
        'X-Hub-Signature-256': signWebhook(openedPayload, webhookSecret),
      },
      body: openedPayload,
    });
    assert.equal(res1.status, 202);
    const j1 = (await res1.json()) as { run_id: string };

    const completed1 = await waitForPrRun(j1.run_id);
    assert.equal(completed1.status, 'completed');
    assert.ok(completed1.summaryCommentId !== null);
    assert.ok(completed1.findingsCount >= 1, 'Expected at least 1 real finding from PR scan');
    assert.ok(completed1.blastRadiusCount >= 1, 'Expected cross-file downstream Blast Radius >= 1');
    assert.ok(jwtVerifiedCount >= 1, 'Expected RS256 App JWT verification on token exchange');
    assert.equal(tokenExchanges, 1, 'Installation access token should be cached');

    // Summary comment assertions
    assert.equal(postedSummaryComments.length, 1);
    const body1 = postedSummaryComments[0].body;
    assert.ok(body1.includes(PR_SUMMARY_MARKER));
    assert.ok(body1.includes('Merge Risk Score:'), 'Summary should include Merge Risk Score');
    assert.ok(body1.includes('Blast Radius:'), 'Summary should include Blast Radius');
    assert.ok(body1.includes('1. Data Layer & Schema'), 'Summary should group findings by Semantic Stack');
    assert.ok(body1.includes('Prompt for AI Agents'), 'Summary should include Prompt for AI Agents block');
    assert.ok(body1.includes('Preserve Stripe idempotency keys'), 'Repo guidance from .auditrules.yaml should be applied');
    assert.ok(body1.includes('Skipped 2'), 'Lockfile and dist/bundle.js should be skipped');

    // Check Run completed as action_required
    assert.equal(checkRuns.length, 1);
    assert.equal(checkRuns[0].status, 'completed');
    assert.equal(checkRuns[0].conclusion, 'action_required');

    // Inline comment review posted on exact added line
    assert.ok(postedReviews.length >= 1, 'Expected inline review comments on added lines');

    // 2. Duplicate delivery with exact same (repo, pr_number, head_sha) is deduplicated
    const dupRes = await fetch(`${appBaseUrl}/api/webhooks/github`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'pull_request',
        'X-Hub-Signature-256': signWebhook(openedPayload, webhookSecret),
      },
      body: openedPayload,
    });
    assert.equal(dupRes.status, 200);
    const dupJson = (await dupRes.json()) as { duplicate?: boolean; run_id?: string };
    assert.equal(dupJson.duplicate, true);
    assert.equal(dupJson.run_id, j1.run_id);
    assert.equal(postedSummaryComments.length, 1, 'Duplicate delivery must not post another comment');

    // 3. Synchronize with new head_sha PATCHes the SAME summary comment in place
    fileContentsBySha[head2] = {
      ...fileContentsBySha[head1],
      'server/stripe-webhook.ts': webhookTs + '\n// follow-up commit\n',
    };

    const syncPayload = JSON.stringify({
      action: 'synchronize',
      installation: { id: 42, account: { login: 'acme', type: 'Organization' } },
      repository: { full_name: 'acme/bookwell', owner: { login: 'acme', type: 'Organization' } },
      pull_request: {
        number: 12,
        draft: false,
        title: 'Add customer RLS migration and Stripe webhook',
        head: { sha: head2 },
        base: { sha: 'base999' },
      },
    });
    const res2 = await fetch(`${appBaseUrl}/api/webhooks/github`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'pull_request',
        'X-Hub-Signature-256': signWebhook(syncPayload, webhookSecret),
      },
      body: syncPayload,
    });
    assert.equal(res2.status, 202);
    const j2 = (await res2.json()) as { run_id: string };
    const completed2 = await waitForPrRun(j2.run_id);
    assert.equal(completed2.status, 'completed');

    assert.equal(postedSummaryComments.length, 1, 'Must NOT post a second summary comment on push');
    assert.equal(patchedSummaryComments.length, 1, 'Must PATCH existing summary comment in place');
    assert.equal(patchedSummaryComments[0].id, completed1.summaryCommentId);
    assert.ok(patchedSummaryComments[0].body.includes(head2.slice(0, 7)));
    assert.equal(tokenExchanges, 1, 'Token cache should be reused across runs');
    assert.equal(postedReviews.length, 1, 'Already-posted inline comment fingerprints must not be duplicated');
  });

  it('upserts and deletes GitHub App installations cleanly via webhook', async () => {
    const createPayload = JSON.stringify({
      action: 'created',
      installation: { id: 888, account: { login: 'new-org', type: 'Organization' } },
    });
    const r1 = await fetch(`${appBaseUrl}/api/webhooks/github`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'installation',
        'X-Hub-Signature-256': signWebhook(createPayload, webhookSecret),
      },
      body: createPayload,
    });
    assert.equal(r1.status, 200);
    assert.equal(instance.githubStore.getInstallation(888)?.accountLogin, 'new-org');

    const deletePayload = JSON.stringify({
      action: 'deleted',
      installation: { id: 888, account: { login: 'new-org', type: 'Organization' } },
    });
    const r2 = await fetch(`${appBaseUrl}/api/webhooks/github`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-GitHub-Event': 'installation',
        'X-Hub-Signature-256': signWebhook(deletePayload, webhookSecret),
      },
      body: deletePayload,
    });
    assert.equal(r2.status, 200);
    assert.equal(instance.githubStore.getInstallation(888), null);
  });
});
