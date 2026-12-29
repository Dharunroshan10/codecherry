import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { createApp, type CreatedAuditServer } from '../index.ts';
import { signAuthJwt } from '../security/authz.ts';
import type { AuditReport } from '../types.ts';

let created: CreatedAuditServer;
let server: http.Server;
let apiBase: string;
let tempRoot: string;
let repoDir: string;
let kavinJwt = '';

async function waitForComplete(eventsUrl: string): Promise<AuditReport> {
  const res = await fetch(`${apiBase}${eventsUrl}`, {
    headers: { Authorization: `Bearer ${kavinJwt}` },
  });
  assert.equal(res.status, 200);
  const text = await res.text();
  const events = text
    .split(/\r?\n/)
    .filter((l) => l.startsWith('data: '))
    .map((l) => JSON.parse(l.slice(6)));
  const done = events.find((e) => e.type === 'complete' && e.report);
  assert.ok(done?.report, 'Expected complete SSE event with report');
  return done.report as AuditReport;
}

before(async () => {
  process.env.ALLOW_LOCAL_REPO_PATH = 'true';
  delete process.env.ANTHROPIC_API_KEY;
  delete process.env.GOOGLE_API_KEY;
  delete process.env.OPENAI_API_KEY;
  delete process.env.NVIDIA_API_KEY;
  kavinJwt = signAuthJwt({ sub: 'founder_kavin' });

  tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'codecherry-flagship-'));
  repoDir = path.join(tempRoot, 'sample-saas');
  await fs.mkdir(path.join(repoDir, 'src', 'db'), { recursive: true });
  await fs.mkdir(path.join(repoDir, 'src', 'services'), { recursive: true });
  await fs.mkdir(path.join(repoDir, 'src', 'routes'), { recursive: true });
  await fs.mkdir(path.join(repoDir, 'src', 'components'), { recursive: true });
  await fs.mkdir(path.join(repoDir, 'src', 'legacy'), { recursive: true });

  // Feature 4: AGENTS.md and .auditrules.yaml in repo root
  await fs.writeFile(
    path.join(repoDir, 'AGENTS.md'),
    '# Repo Security Guidelines\n- Always preserve tenant_id scoping on billing queries.\n- Keep auth handlers surgical without changing response DTOs.\n',
  );
  await fs.writeFile(
    path.join(repoDir, '.auditrules.yaml'),
    'ignore_rules:\n  - debug-secret-log\nrules:\n  - Require parameterized SQL in all db helpers.\n',
  );

  // Layer 1: Data layer imported by billingService -> checkoutRoute -> BillingPanel.tsx (Blast Radius = 3!)
  await fs.writeFile(
    path.join(repoDir, 'src', 'db', 'billingDb.ts'),
    [
      'export async function runRawBillingQuery(userId: string) {',
      '  const sql = `SELECT * FROM invoices WHERE user_id = ${userId}`;',
      '  return sql;',
      '}',
      '',
      'export function unusedOrphanDbHelper(a: number, b: number) {',
      '  return a + b;',
      '}',
      '',
      'export function sharedFormatMoney(cents: number) {',
      '  const dollars = (cents / 100).toFixed(2);',
      '  const label = `$${dollars} USD`;',
      '  const clean = label.trim();',
      '  const parts = clean.split(" ");',
      '  return parts.join(" ");',
      '}',
    ].join('\n'),
  );

  // Layer 2: Service importing billingDb + duplicate helper + empty catch {}
  await fs.writeFile(
    path.join(repoDir, 'src', 'services', 'billingService.ts'),
    [
      "import { runRawBillingQuery } from '../db/billingDb';",
      '',
      'export async function fetchCustomerInvoices(uid: string) {',
      '  try {',
      '    return await runRawBillingQuery(uid);',
      '  } catch (e) {}',
      '  return null;',
      '}',
      '',
      'export function duplicateFormatMoney(cents: number) {',
      '  const dollars = (cents / 100).toFixed(2);',
      '  const label = `$${dollars} USD`;',
      '  const clean = label.trim();',
      '  const parts = clean.split(" ");',
      '  return parts.join(" ");',
      '}',
    ].join('\n'),
  );

  // Layer 3: Public API route importing billingService
  await fs.writeFile(
    path.join(repoDir, 'src', 'routes', 'checkout.ts'),
    [
      "import express from 'express';",
      "import { fetchCustomerInvoices } from '../services/billingService';",
      'const app = express();',
      "app.get('/api/billing/invoices', async (req, res) => {",
      '  console.log("debug password check", req.headers.authorization);', // suppressed by .auditrules.yaml!
      '  const data = await fetchCustomerInvoices(String(req.query.uid));',
      '  res.json({ data });',
      '});',
      'export default app;',
    ].join('\n'),
  );

  // Layer 4: React UI component importing checkout/service + leftover MOCK_USERS array
  await fs.writeFile(
    path.join(repoDir, 'src', 'components', 'BillingPanel.tsx'),
    [
      "import { fetchCustomerInvoices } from '../services/billingService';",
      'const MOCK_USERS = [{ id: "1", email: "demo@fake.test" }];',
      'export function BillingPanel() {',
      '  void fetchCustomerInvoices(MOCK_USERS[0].id);',
      '  return <div>Billing</div>;',
      '}',
    ].join('\n'),
  );

  // Unreachable dead module (not imported by any entrypoint!) with non-critical SAST hit (localStorage)
  await fs.writeFile(
    path.join(repoDir, 'src', 'legacy', 'oldUnusedDraft.ts'),
    [
      'function saveDraftToken(tok: string) {',
      '  localStorage.setItem("session_token", tok);',
      '}',
    ].join('\n'),
  );

  created = createApp({
    dbPath: path.join(tempRoot, 'flagship.sqlite'),
    allowLoopbackForTest: true,
  });
  server = created.app.listen(0, '127.0.0.1');
  await new Promise<void>((r) => server.once('listening', r));
  apiBase = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
});

after(async () => {
  server?.close();
  await created?.close();
  await fs.rm(tempRoot, { recursive: true, force: true }).catch(() => undefined);
});

let initialReport: AuditReport;

test('1. Feature 1, 2, 3 & 5: Blast Radius, Merge Risk, AI Slop, Reachability, Semantic Stacks & Mermaid', async () => {
  const res = await fetch(`${apiBase}/api/audits`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': 'idem-flagship-1',
      Authorization: `Bearer ${kavinJwt}`,
    },
    body: JSON.stringify({ localRepoPath: repoDir, depth: 'deep', mode: 'full' }),
  });
  assert.equal(res.status, 202);
  const { stream_url } = (await res.json()) as { stream_url: string };
  initialReport = await waitForComplete(stream_url);

  // Feature 1: Merge Risk Score & Blast Radius
  assert.ok(initialReport.mergeRiskScore > 0 && initialReport.mergeRiskScore <= 100);
  assert.ok(initialReport.blastRadiusSummary);
  assert.equal(initialReport.blastRadiusSummary.reactComponentsCount, 1);
  assert.equal(initialReport.blastRadiusSummary.publicRoutesCount, 1);

  const sqliFinding = initialReport.findings.find((f) => f.ruleId === 'sql-injection');
  assert.ok(sqliFinding, 'Expected sql-injection finding in billingDb.ts');
  assert.equal(
    sqliFinding.blastRadiusCount,
    3,
    `Expected billingDb.ts blast radius = 3 downstream files (billingService, checkout, BillingPanel), got ${sqliFinding.blastRadiusCount}`,
  );
  assert.ok((sqliFinding.findingRiskScore ?? 0) >= 60);

  // Feature 2: Antigravity / Cursor / Claude Code prompt cites symbol + downstream Blast Radius files + repo rules
  const agyPrompt = sqliFinding.toolPrompts.antigravity.prompt;
  assert.ok(agyPrompt.includes('src/db/billingDb.ts'));
  assert.ok(agyPrompt.includes('Downstream Blast Radius (3 dependent files'));
  assert.ok(agyPrompt.includes('src/services/billingService.ts'));
  assert.ok(agyPrompt.includes('AGENTS.md'));

  // Feature 3: Semantic Stacks & valid Mermaid.js flowchart
  const mermaid = initialReport.architectureMermaid ?? '';
  assert.ok(mermaid.startsWith('flowchart LR'));
  assert.ok(mermaid.includes('subgraph'));
  assert.ok(mermaid.includes('-->'));
  assert.equal(sqliFinding.semanticStack, '1. Data Layer & Schema');

  // Feature 4 (.auditrules.yaml): debug-secret-log was suppressed
  assert.ok(!initialReport.findings.some((f) => f.ruleId === 'debug-secret-log'));
  assert.ok(initialReport.repoRulesLoaded?.includes('AGENTS.md'));
  assert.ok(initialReport.repoRulesLoaded?.includes('.auditrules.yaml'));

  // Feature 5: AI Slop rules detected + unreachable dead-code localStorage hit pruned!
  const ruleIds = new Set(initialReport.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has('slop-empty-catch'), 'Expected slop-empty-catch');
  assert.ok(ruleIds.has('slop-leftover-mock-data'), 'Expected slop-leftover-mock-data');
  assert.ok(ruleIds.has('slop-duplicate-helper'), 'Expected slop-duplicate-helper');
  assert.ok(ruleIds.has('slop-unused-export'), 'Expected slop-unused-export');
  assert.ok(
    !ruleIds.has('sensitive-local-storage'),
    'Expected unreachable dead-code localStorage finding in oldUnusedDraft.ts to be pruned',
  );
  assert.ok((initialReport.unreachableFilteredCount ?? 0) >= 1);
});

test('2. Feature 4: "Dismiss & Learn" persists team memory & suppresses finding on future scans', async () => {
  const target = initialReport.findings.find((f) => f.ruleId === 'slop-leftover-mock-data');
  assert.ok(target, 'Expected leftover mock finding to dismiss');

  const dismissRes = await fetch(
    `${apiBase}/api/audits/${initialReport.id}/findings/${encodeURIComponent(target.id)}/dismiss`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${kavinJwt}` },
      body: JSON.stringify({ reason: 'Intentional fallback fixture for offline mode' }),
    },
  );
  assert.equal(dismissRes.status, 200);
  const dismissData = (await dismissRes.json()) as { ok: boolean; report: AuditReport };
  assert.equal(dismissData.ok, true);
  assert.ok(!dismissData.report.findings.some((f) => f.id === target.id));

  // Run a fresh full scan (skipCache: true) and confirm the dismissed finding stays suppressed!
  const nextRes = await fetch(`${apiBase}/api/audits`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': 'idem-flagship-2',
      Authorization: `Bearer ${kavinJwt}`,
    },
    body: JSON.stringify({
      localRepoPath: repoDir,
      depth: 'deep',
      mode: 'full',
      skipCache: true,
    }),
  });
  assert.equal(nextRes.status, 202);
  const { stream_url } = (await nextRes.json()) as { stream_url: string };
  const nextReport = await waitForComplete(stream_url);
  assert.ok(
    !nextReport.findings.some((f) => f.ruleId === 'slop-leftover-mock-data'),
    'Dismissed finding must remain suppressed in subsequent scans',
  );
  assert.ok((nextReport.suppressedCount ?? 0) >= 2);
});
