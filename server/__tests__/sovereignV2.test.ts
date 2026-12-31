import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  isPathAllowedByRoe,
  isUrlAllowedByRoe,
  loadRoePolicyFromFiles,
} from '../security/roePolicy.ts';
import {
  issueTrustCertificate,
  renderTrustBadgeSvg,
  verifyTrustCertificate,
} from '../security/trustCertificate.ts';
import { scanFileForSast } from '../stage1/sastScanner.ts';
import { parseFileAst } from '../stage2/astParser.ts';
import { buildAttackChains } from '../stage2/attackChainBuilder.ts';
import { buildWholeCodebaseGraph } from '../stage2/blastRadius.ts';
import { runDeterministicNegativeControlVerifier } from '../stage4/specialistPipeline.ts';
import {
  attachVerifiedVaccinePatches,
  generateVaccinePatch,
  verifyVaccinePatch,
} from '../vaccine/vaccineEngine.ts';
import type { CodeEdge, CodeSymbol, CollectedFile } from '../types.ts';

function toCollected(filePath: string, content: string): CollectedFile {
  return {
    path: filePath,
    content,
    sha256: crypto.createHash('sha256').update(content).digest('hex'),
    bytes: Buffer.byteLength(content, 'utf8'),
    lines: content.split(/\r?\n/).length,
    language: filePath.endsWith('.sql') ? 'sql' : filePath.endsWith('.tsx') ? 'tsx' : 'typescript',
  };
}

describe('CodeCherry v2 Sovereign Security Engine', () => {
  it('1. Expanded SaaS SAST + Negative-Control Verifier catches real bugs and suppresses mitigated code', () => {
    const vulnJwt = toCollected(
      'server/auth/jwtCheck.ts',
      `import jwt from 'jsonwebtoken';\nexport function parse(token: string) { return jwt.decode(token); }\n`,
    );
    const safeJwt = toCollected(
      'server/auth/jwtSafe.ts',
      `import jwt from 'jsonwebtoken';\nexport function parse(token: string) { return jwt.verify(token, process.env.JWT_SECRET!, { algorithms: ['HS256'] }); }\n`,
    );
    const vulnPrice = toCollected(
      'server/billing/checkout.ts',
      `export function charge(req: any, stripe: any) { const amount = req.body.amount; return stripe.paymentIntents.create({ amount }); }\n`,
    );
    const safePrice = toCollected(
      'server/billing/safeCheckout.ts',
      `import { getBillingPlan } from './plans.ts';\nexport function charge(req: any, stripe: any) { const plan = getBillingPlan(req.body.planKey); return stripe.paymentIntents.create({ amount: plan.pricePaise }); }\n`,
    );
    const vulnIdor = toCollected(
      'server/routes/docs.ts',
      `export function getDoc(req: any, supabase: any) { return supabase.from('docs').select('*').eq('id', req.params.id); }\n`,
    );
    const safeIdor = toCollected(
      'server/routes/safeDocs.ts',
      `export function getDoc(req: any, supabase: any) { return supabase.from('docs').select('*').eq('id', req.params.id).eq('user_id', req.user.id); }\n`,
    );

    const vulnHits = [vulnJwt, vulnPrice, vulnIdor].flatMap((f) => scanFileForSast(f.path, f.content, 'deep'));
    const safeHits = [safeJwt, safePrice, safeIdor].flatMap((f) => scanFileForSast(f.path, f.content, 'deep'));

    const vulnVerified = runDeterministicNegativeControlVerifier({
      files: [vulnJwt, vulnPrice, vulnIdor],
      symbols: [],
      findings: vulnHits,
    });
    const safeVerified = runDeterministicNegativeControlVerifier({
      files: [safeJwt, safePrice, safeIdor],
      symbols: [],
      findings: safeHits,
    });

    assert.ok(vulnVerified.verifiedFindings.some((f) => f.ruleId === 'jwt-none-or-decode-only'));
    assert.ok(vulnVerified.verifiedFindings.some((f) => f.ruleId === 'client-trusted-price'));
    assert.ok(vulnVerified.verifiedFindings.some((f) => f.ruleId === 'idor-unscoped-lookup'));
    assert.equal(safeVerified.verifiedFindings.length, 0);
  });

  it('2. Multi-Hop Attack-Chain Builder links public routes through pivots to SQLi sinks and renders valid Mermaid', () => {
    const routeFile = toCollected(
      'server/routes/orders.ts',
      `import { loadOrder } from '../services/orderService.ts';\nexport async function getOrder(req: any, res: any) { res.json(await loadOrder(req.query.id)); }\n`,
    );
    const svcFile = toCollected(
      'server/services/orderService.ts',
      `export async function loadOrder(id: string) { return db.query(\`SELECT * FROM orders WHERE id = '\${id}'\`); }\n`,
    );
    const files = [routeFile, svcFile];
    const known = new Set(files.map((f) => f.path));
    const symbols: CodeSymbol[] = [];
    const edges: CodeEdge[] = [];
    for (const f of files) {
      const ast = parseFileAst(f, known);
      for (const s of ast.symbols) symbols.push({ ...s, repoId: 'r', commitSha: 'c' });
      for (const e of ast.edges) edges.push({ ...e, repoId: 'r', commitSha: 'c' });
    }
    const findings = scanFileForSast(svcFile.path, svcFile.content, 'deep');
    const graph = buildWholeCodebaseGraph({ files, symbols, edges, findings });
    const result = buildAttackChains({ files, symbols, edges, blastByFile: graph.blastByFile, findings });

    assert.ok(result.chains.length >= 1);
    assert.equal(result.chains[0].hops[0].role, 'entry');
    assert.equal(result.chains[0].hops[result.chains[0].hops.length - 1].role, 'impact');
    assert.match(result.mermaid, /^flowchart LR/);
    assert.match(result.mermaid, /-->/);
  });

  it('3. Closed-Loop Vaccine generates surgical diffs and proves re-scan eliminates the bug', () => {
    const rlsFile = toCollected(
      'supabase/migrations/0009_open.sql',
      `ALTER TABLE customers ENABLE ROW LEVEL SECURITY;\nCREATE POLICY open_read ON customers FOR SELECT USING (true);\n`,
    );
    const findings = scanFileForSast(rlsFile.path, rlsFile.content, 'deep');
    assert.ok(findings.length >= 1);

    const generated = generateVaccinePatch({ finding: findings[0], file: rlsFile });
    assert.ok(generated !== null);
    assert.match(generated.patch.unifiedDiff, /^-.*USING \(true\)/m);
    assert.match(generated.patch.unifiedDiff, /^\+.*auth\.uid\(\)/m);

    const check = verifyVaccinePatch({
      finding: findings[0],
      originalFile: rlsFile,
      patchedContent: generated.patchedContent,
    });
    assert.equal(check.verified, true);
    assert.equal(check.vaccineStatus, 'VACCINE_VERIFIED');

    const attached = attachVerifiedVaccinePatches({ files: [rlsFile], symbols: [], findings });
    assert.equal(attached.verifiedCount, 1);
    assert.equal(attached.findings[0].vaccinePatch?.vaccineStatus, 'VACCINE_VERIFIED');
  });

  it('4. Rules of Engagement policy parses codecherry.roe.json and enforces excludedPaths & allowedDomains', () => {
    const roeFile = toCollected(
      'codecherry.roe.json',
      JSON.stringify({
        mode: 'safe_readonly',
        allowedDomains: ['app.codecherry.test', '*.staging.codecherry.test'],
        excludedPaths: ['scripts/seed/', 'legacy/'],
        maxDastPages: 6,
        maxTokenBudget: 3000,
      }),
    );
    const policy = loadRoePolicyFromFiles([roeFile]);
    assert.equal(policy.source, 'codecherry.roe.json');
    assert.equal(policy.maxDastPages, 6);
    assert.equal(isPathAllowedByRoe('scripts/seed/demo.ts', policy), false);
    assert.equal(isPathAllowedByRoe('server/routes/orders.ts', policy), true);
    assert.equal(isUrlAllowedByRoe('https://app.codecherry.test/login', policy), true);
    assert.equal(isUrlAllowedByRoe('https://api.staging.codecherry.test', policy), true);
    assert.equal(isUrlAllowedByRoe('https://evil.example', policy), false);
  });

  it('5. Trust Certificate signs & verifies via HMAC-SHA256, rejects tampering, and renders SVG badge', () => {
    const cert = issueTrustCertificate({
      auditId: 'audit-v2-cert',
      targetLabel: 'acme-saas',
      commitSha: 'abc1234',
      score: 96,
      counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 1, LOW: 0 },
      attackChainCount: 0,
      verifiedFixesCount: 2,
    });
    assert.equal(cert.grade, 'A+');
    assert.equal(cert.status, 'PASS');
    assert.equal(verifyTrustCertificate(cert), true);
    assert.equal(verifyTrustCertificate({ ...cert, score: 100 }), false);

    const svg = renderTrustBadgeSvg(cert);
    assert.match(svg, /^<svg /);
    assert.match(svg, /A\+ · 96\/100/);
    assert.match(svg, /<\/svg>$/);
  });

  it('6. Zero-install CLI (bin/codecherry.ts) outputs JSON & SARIF and exits 1 on --fail-on critical', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cc-cli-test-'));
    try {
      fs.writeFileSync(
        path.join(tmpDir, 'open.sql'),
        `CREATE POLICY p ON users FOR SELECT USING (true);\n`,
        'utf8',
      );

      const jsonOut = execFileSync(
        process.execPath,
        [path.resolve('node_modules/tsx/dist/cli.mjs'), path.resolve('bin/codecherry.ts'), 'scan', tmpDir, '--json'],
        { encoding: 'utf8' },
      );
      const parsed = JSON.parse(jsonOut) as { counts: { CRITICAL: number }; vaccineVerifiedCount: number; trustCertificate: { grade: string } };
      assert.ok(parsed.counts.CRITICAL >= 1);
      assert.ok(parsed.vaccineVerifiedCount >= 1);
      assert.ok(parsed.trustCertificate.grade);

      const sarifOut = execFileSync(
        process.execPath,
        [path.resolve('node_modules/tsx/dist/cli.mjs'), path.resolve('bin/codecherry.ts'), 'scan', tmpDir, '--sarif'],
        { encoding: 'utf8' },
      );
      const sarif = JSON.parse(sarifOut) as { version: string; runs: Array<{ results: unknown[] }> };
      assert.equal(sarif.version, '2.1.0');
      assert.ok(sarif.runs[0].results.length >= 1);

      let exitedNonZero = false;
      try {
        execFileSync(
          process.execPath,
          [path.resolve('node_modules/tsx/dist/cli.mjs'), path.resolve('bin/codecherry.ts'), 'scan', tmpDir, '--fail-on', 'critical'],
          { encoding: 'utf8' },
        );
      } catch (err) {
        exitedNonZero = (err as { status?: number }).status === 1;
      }
      assert.equal(exitedNonZero, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
