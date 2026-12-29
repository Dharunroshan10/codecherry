import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import JSZip from 'jszip';
import { createApp, type CreatedAuditServer } from '../index.ts';
import { signAuthJwt } from '../security/authz.ts';
import { scrubSecrets } from '../security/logScrubber.ts';
import { assertSafePublicUrl, SsrfError } from '../security/ssrfGuard.ts';
import type { AuditEventPayload, AuditReport } from '../types.ts';

let created: CreatedAuditServer;
let server: http.Server;
let apiBase: string;
let tempRoot: string;
let repoDir: string;
let baseCommitSha: string;
let mockTargetServer: http.Server;
let mockTargetUrl: string;
let authToken = '';

async function readSseReport(eventsUrl: string): Promise<{ events: AuditEventPayload[]; report: AuditReport }> {
  const res = await fetch(`${apiBase}${eventsUrl}`, {
    headers: { Authorization: `Bearer ${authToken}` },
  });
  assert.equal(res.status, 200, `SSE endpoint returned ${res.status}`);
  const text = await res.text();
  const events: AuditEventPayload[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.startsWith('data: ')) continue;
    events.push(JSON.parse(line.slice(6)) as AuditEventPayload);
  }
  const done = events.find((e) => e.type === 'complete' && e.report);
  assert.ok(done && done.report, `Expected SSE complete event with report; got events: ${events.map((e) => e.type).join(',')}`);
  return { events, report: done.report };
}

before(async () => {
  process.env.ALLOW_LOCAL_REPO_PATH = 'true';
  delete process.env.ANTHROPIC_API_KEY;
  delete process.env.GOOGLE_API_KEY;
  delete process.env.OPENAI_API_KEY;
  delete process.env.NVIDIA_API_KEY;
  authToken = signAuthJwt({ sub: 'audit-engine-tester' });

  tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'codecherry-test-'));
  repoDir = path.join(tempRoot, 'big-repo');
  await fs.mkdir(path.join(repoDir, 'src', 'modules'), { recursive: true });
  await fs.mkdir(path.join(repoDir, 'src', 'routes'), { recursive: true });
  await fs.mkdir(path.join(repoDir, 'supabase', 'migrations'), { recursive: true });
  await fs.mkdir(path.join(repoDir, 'node_modules', 'fake-pkg'), { recursive: true });

  // .gitignore + ignored file + lockfile + binary + oversized file
  await fs.writeFile(path.join(repoDir, '.gitignore'), 'ignored-dir/\n*.log\n');
  await fs.mkdir(path.join(repoDir, 'ignored-dir'), { recursive: true });
  await fs.writeFile(path.join(repoDir, 'ignored-dir', 'skip.ts'), 'export const x = 1;\n');
  await fs.writeFile(path.join(repoDir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: {} }));
  await fs.writeFile(path.join(repoDir, 'node_modules', 'fake-pkg', 'index.js'), 'module.exports = {};\n');
  await fs.writeFile(path.join(repoDir, 'src', 'binary.bin'), Buffer.from([0x00, 0x01, 0x02, 0x03]));
  await fs.writeFile(path.join(repoDir, 'src', 'huge.ts'), 'export const pad = "' + 'a'.repeat(530 * 1024) + '";\n');

  // Manifest with unpinned + typosquat dependency
  await fs.writeFile(
    path.join(repoDir, 'package.json'),
    JSON.stringify({
      name: 'big-test-app',
      dependencies: {
        express: '*',
        lodas: '4.17.21',
      },
    }),
  );

  // Real security vulnerabilities to detect across Stage 1, 2, 4
  await fs.writeFile(
    path.join(repoDir, 'supabase', 'migrations', '0001_rls.sql'),
    `CREATE TABLE customers (id uuid PRIMARY KEY, email text);\nCREATE POLICY "allow_all" ON customers FOR SELECT USING (true);\n`,
  );
  await fs.writeFile(
    path.join(repoDir, 'src', 'routes', 'payments.ts'),
    `import express from 'express';\nconst app = express();\nexport const STRIPE_WEBHOOK = 'whsec_testRealFormatValue1234567890';\napp.post('/api/billing/webhook', async (req, res) => {\n  const payload = req.body;\n  if (payload.type === 'checkout.session.completed') {\n    res.json({ ok: true });\n  }\n});\n`,
  );
  await fs.writeFile(
    path.join(repoDir, 'src', 'routes', 'admin.ts'),
    `import express from 'express';\nconst router = express.Router();\nfunction requireAuth(req, res, next) { next(); }\nrouter.post('/api/admin/rotate', requireAuth, (req, res) => res.json({ ok: true }));\nrouter.delete('/api/admin/user', (req, res) => {\n  const sql = \`DELETE FROM users WHERE id = \${req.query.id}\`;\n  res.json({ sql });\n});\n`,
  );

  // Generate 1,050 real TypeScript source modules
  for (let i = 0; i < 1050; i++) {
    const content = `export function helperModule${i}(input: string): string {\n  return input.trim() + '_${i}';\n}\n`;
    await fs.writeFile(path.join(repoDir, 'src', 'modules', `mod_${i}.ts`), content);
  }

  // Initialize real git repo & initial commit
  execFileSync('git', ['init'], { cwd: repoDir });
  execFileSync('git', ['config', 'user.email', 'test@codecherry.local'], { cwd: repoDir });
  execFileSync('git', ['config', 'user.name', 'CodeCherry Test'], { cwd: repoDir });
  execFileSync('git', ['add', '.'], { cwd: repoDir });
  execFileSync('git', ['commit', '-m', 'initial commit'], { cwd: repoDir });
  baseCommitSha = execFileSync('git', ['-C', repoDir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();

  // Start ephemeral local HTTP target for defensive DAST prober verification
  mockTargetServer = http.createServer((req, res) => {
    if (req.url === '/.well-known/codecherry-verify.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('owner-proof-123');
      return;
    }
    if (req.url === '/app.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript' });
      res.end(`fetch('/api/orders'); const leaky = 'AKIA1234567890ABCDEF';\n//# sourceMappingURL=app.js.map`);
      return;
    }
    if (req.url === '/app.js.map') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"version":3}');
      return;
    }
    if (req.url === '/api/orders') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'text/html',
      'Access-Control-Allow-Origin': req.headers.origin || '*',
      'Access-Control-Allow-Credentials': 'true',
      'Set-Cookie': 'session_id=abc123; Path=/',
    });
    res.end('<html><head></head><body><a href="/about">About</a><script src="/app.js"></script></body></html>');
  });
  await new Promise<void>((r) => mockTargetServer.listen(0, '127.0.0.1', r));
  const targetAddr = mockTargetServer.address() as { port: number };
  mockTargetUrl = `http://127.0.0.1:${targetAddr.port}`;

  // Start Express audit server
  created = createApp({
    dbPath: path.join(tempRoot, 'test-audit.sqlite'),
    allowLoopbackForTest: true,
  });
  server = created.app.listen(0, '127.0.0.1');
  await new Promise<void>((r) => server.once('listening', r));
  const addr = server.address() as { port: number };
  apiBase = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  server?.close();
  mockTargetServer?.close();
  await created?.close();
  await fs.rm(tempRoot, { recursive: true, force: true }).catch(() => undefined);
});

test('1. Secret/token scrubber redacts keys and URL credentials', () => {
  const dirty = 'Failed cloning https://user:ghp_1234567890abcdefghijklmnop@github.com/a/b with sk-proj-1234567890abcdefghijklmnop';
  const clean = scrubSecrets(dirty);
  assert.ok(!clean.includes('ghp_1234567890'));
  assert.ok(!clean.includes('sk-proj-1234567890'));
  assert.ok(clean.includes('[REDACTED]'));
});

test('2. SSRF guard blocks loopback, private CIDRs, and cloud metadata IPs', async () => {
  for (const blocked of [
    'http://127.0.0.1:8080/secret',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.5/internal',
    'http://192.168.1.1/admin',
    'http://localhost:3000/',
    'file:///etc/passwd',
  ]) {
    await assert.rejects(() => assertSafePublicUrl(blocked), SsrfError);
  }
});

let firstAuditId = '';

test('3. Full 1,050+ file repo audit via async queue + SSE streams real findings & tool prompts', async () => {
  const startRes = await fetch(`${apiBase}/api/audit/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authToken}` },
    body: JSON.stringify({
      localRepoPath: repoDir,
      depth: 'deep',
      mode: 'full',
      sourceLabel: 'big-repo',
    }),
  });
  assert.equal(startRes.status, 202);
  const startData = (await startRes.json()) as { auditId: string; eventsUrl: string };
  firstAuditId = startData.auditId;

  const { events, report } = await readSseReport(startData.eventsUrl);
  assert.ok(events.length >= 4, 'Expected multiple streamed SSE events');
  assert.ok(report.filesScanned >= 1050, `Expected >= 1050 scanned files, got ${report.filesScanned}`);
  assert.ok(report.skippedBreakdown.gitignore >= 1, 'Expected gitignore skips logged');
  assert.ok(report.skippedBreakdown.vendored >= 1, 'Expected vendored skips logged');
  assert.ok(report.skippedBreakdown.lockfile >= 1, 'Expected lockfile skips logged');
  assert.ok(report.skippedBreakdown.oversized >= 1, 'Expected >500KB skips logged');
  assert.ok(report.symbolsCount >= 1050, `Expected AST symbols >= 1050, got ${report.symbolsCount}`);
  assert.ok(report.chunksCount >= 1050, `Expected AST chunks >= 1050, got ${report.chunksCount}`);

  // Confirm Stage 1 + Stage 4 detections
  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('permissive-rls'), 'Expected permissive-rls finding');
  assert.ok(ruleIds.has('dep-unpinned-package'), 'Expected unpinned dependency finding');
  assert.ok(ruleIds.has('dep-possible-typosquat'), 'Expected typosquatting finding');
  assert.ok(ruleIds.has('sql-injection'), 'Expected SQL injection finding');
  assert.ok(ruleIds.has('unverified-webhook'), 'Expected unverified webhook finding');
  assert.ok(ruleIds.has('secret-stripe-live-key'), 'Expected Stripe secret key finding');
  assert.ok(ruleIds.has('arch-billing-no-idempotency'), 'Expected cross-file billing idempotency finding');

  // Confirm all 6 tool-targeted prompts exist with verification commands
  const first = report.findings[0];
  for (const tool of ['cursor', 'lovable', 'bolt', 'replit', 'claude-code', 'codex'] as const) {
    assert.ok(first.toolPrompts[tool]?.prompt.length > 20, `Missing tool prompt for ${tool}`);
    assert.ok(first.toolPrompts[tool]?.verificationCommand.length > 5, `Missing verify cmd for ${tool}`);
  }
});

test('4. Incremental PR/commit diff rescan hits >95% SHA cache and verifies fixed finding', async () => {
  // Fix permissive RLS policy and commit
  await fs.writeFile(
    path.join(repoDir, 'supabase', 'migrations', '0001_rls.sql'),
    `CREATE TABLE customers (id uuid PRIMARY KEY, email text);\nCREATE POLICY "own_rows" ON customers FOR SELECT USING (auth.uid() = id);\n`,
  );
  execFileSync('git', ['add', 'supabase/migrations/0001_rls.sql'], { cwd: repoDir });
  execFileSync('git', ['commit', '-m', 'fix customer rls policy'], { cwd: repoDir });

  const rescanRes = await fetch(`${apiBase}/api/audit/${firstAuditId}/rescan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authToken}` },
    body: JSON.stringify({ baseSha: baseCommitSha }),
  });
  assert.equal(rescanRes.status, 202);
  const rescanData = (await rescanRes.json()) as { eventsUrl: string };
  const { report } = await readSseReport(rescanData.eventsUrl);

  assert.equal(report.mode, 'diff', 'Expected diff mode on rescan');
  assert.ok(report.cacheHitRatio > 0.95, `Expected >95% cache hit ratio, got ${report.cacheHitRatio}`);
  assert.ok(report.verificationSummary, 'Expected verification diff summary');
  assert.ok(
    report.verificationSummary.verifiedFixedTitles.some((f) => f.ruleId === 'permissive-rls'),
    'Expected permissive-rls to be marked VERIFIED_FIXED',
  );
  assert.ok(
    report.verificationSummary.persistentCount >= 1,
    'Expected remaining unpatched issues marked PERSISTENT',
  );
});

test('5. Archive upload extracts valid zip and rejects zip-slip traversal', async () => {
  // Valid zip
  const goodZip = new JSZip();
  goodZip.file('app/index.ts', 'export const bad = eval(req.query.code);\n');
  const goodBuf = await goodZip.generateAsync({ type: 'nodebuffer' });

  const goodForm = new FormData();
  goodForm.append('depth', 'deep');
  goodForm.append('zipUpload', new Blob([new Uint8Array(goodBuf)], { type: 'application/zip' }), 'good.zip');
  const goodRes = await fetch(`${apiBase}/api/audit/start`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${authToken}` },
    body: goodForm,
  });
  assert.equal(goodRes.status, 202);
  const goodData = (await goodRes.json()) as { eventsUrl: string };
  const { report } = await readSseReport(goodData.eventsUrl);
  assert.equal(report.mode, 'archive');
  assert.ok(report.findings.some((f) => f.ruleId === 'xss-dom-sink'));

  // Malicious zip-slip archive: embed raw `../../escaped.txt` entry directly in central directory
  const evilZip = new JSZip();
  evilZip.file('SAFE_PLACEHOLDER/escaped.txt', 'pwned');
  const rawEvilBuf = await evilZip.generateAsync({ type: 'nodebuffer' });
  const evilBuf = Buffer.from(rawEvilBuf.toString('latin1').replaceAll('SAFE_PLACEHOLDER/', '../../'), 'latin1');
  const evilForm = new FormData();
  evilForm.append('depth', 'deep');
  evilForm.append('zipUpload', new Blob([new Uint8Array(evilBuf)], { type: 'application/zip' }), 'evil.zip');
  const evilRes = await fetch(`${apiBase}/api/audit/start`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${authToken}` },
    body: evilForm,
  });
  assert.equal(evilRes.status, 400);
});

test('6. Live Web Prober (Stage 3) detects headers, cookies, CORS, bundle secret & source map', async () => {
  const startRes = await fetch(`${apiBase}/api/audit/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authToken}` },
    body: JSON.stringify({
      url: mockTargetUrl,
      ownershipToken: 'owner-proof-123',
      depth: 'deep',
      mode: 'url',
    }),
  });
  assert.equal(startRes.status, 202);
  const data = (await startRes.json()) as { eventsUrl: string };
  const { report } = await readSseReport(data.eventsUrl);
  const rules = new Set(report.findings.map((f) => f.ruleId));
  assert.ok(rules.has('dast-missing-csp'), 'Expected missing CSP');
  assert.ok(rules.has('dast-cors-reflected-credentials'), 'Expected reflected CORS + credentials');
  assert.ok(rules.has('dast-insecure-cookie'), 'Expected insecure auth cookie');
  assert.ok(rules.has('secret-aws-access-key'), 'Expected AWS key exposed in JS bundle');
  assert.ok(rules.has('dast-public-sourcemap'), 'Expected public source map finding');
});

test('7. Grounded chatbot cites real files and refuses unseen file claims', async () => {
  const okRes = await fetch(`${apiBase}/api/audit/${firstAuditId}/chat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authToken}` },
    body: JSON.stringify({ question: 'Where is the Stripe webhook issue in payments.ts?' }),
  });
  assert.equal(okRes.status, 200);
  const okBody = (await okRes.json()) as { citations: Array<{ file: string }>; grounded: boolean; answer: string; unseenFilesRefused?: string[] };
  assert.equal(okBody.grounded, true);
  assert.ok(okBody.citations.length > 0, `Expected real file:line citations; got ${JSON.stringify(okBody)}`);
  assert.ok(okBody.answer.includes('payments.ts'), 'Expected answer to cite payments.ts');

  const refuseRes = await fetch(`${apiBase}/api/audit/${firstAuditId}/chat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authToken}` },
    body: JSON.stringify({ question: 'Is src/secrets/nonexistent_vault.ts secure?' }),
  });
  assert.equal(refuseRes.status, 200);
  const refuseBody = (await refuseRes.json()) as { unseenFilesRefused: string[]; answer: string };
  assert.ok(refuseBody.unseenFilesRefused.includes('src/secrets/nonexistent_vault.ts'));
  assert.ok(refuseBody.answer.toLowerCase().includes("haven't seen"));
});
