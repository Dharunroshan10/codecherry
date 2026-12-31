import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { scanFileForSast } from '../../server/stage1/sastScanner.ts';
import { scanFileForSecrets } from '../../server/stage1/secretScanner.ts';
import { parseFileAst } from '../../server/stage2/astParser.ts';
import { buildAttackChains } from '../../server/stage2/attackChainBuilder.ts';
import { buildWholeCodebaseGraph } from '../../server/stage2/blastRadius.ts';
import { runDeterministicNegativeControlVerifier } from '../../server/stage4/specialistPipeline.ts';
import { attachVerifiedVaccinePatches } from '../../server/vaccine/vaccineEngine.ts';
import type { CodeEdge, CodeSymbol, CollectedFile } from '../../server/types.ts';
import { CODECHERRY_BENCHMARK_CASES } from './cases.ts';

function detectLang(p: string): string {
  if (p.endsWith('.sql')) return 'sql';
  if (p.endsWith('.tsx')) return 'tsx';
  if (p.endsWith('.ts')) return 'typescript';
  if (p.endsWith('.js')) return 'javascript';
  return 'text';
}

interface CaseOutcome {
  id: string;
  title: string;
  category: string;
  expectedVulnerable: boolean;
  detected: boolean;
  outcome: 'TP' | 'FN' | 'FP' | 'TN';
  findingsCount: number;
  rulesTriggered: string[];
  attackChainsCount: number;
  vaccineVerifiedCount: number;
  elapsedMs: number;
}

const startedAt = Date.now();
const outcomes: CaseOutcome[] = [];
let vaccineExpected = 0;
let vaccinePassed = 0;
let attackChainExpected = 0;
let attackChainPassed = 0;

for (const c of CODECHERRY_BENCHMARK_CASES) {
  const t0 = Date.now();
  const collected: CollectedFile[] = c.files.map((f) => ({
    path: f.path,
    content: f.content,
    sha256: crypto.createHash('sha256').update(f.content).digest('hex'),
    bytes: Buffer.byteLength(f.content, 'utf8'),
    lines: f.content.split(/\r?\n/).length,
    language: detectLang(f.path),
  }));

  const rawFindings = collected.flatMap((f) => [
    ...scanFileForSecrets(f.path, f.content),
    ...scanFileForSast(f.path, f.content, 'deep'),
  ]);

  const knownPaths = new Set(collected.map((f) => f.path));
  const symbols: CodeSymbol[] = [];
  const edges: CodeEdge[] = [];
  for (const f of collected) {
    const ast = parseFileAst(f, knownPaths);
    for (const s of ast.symbols) symbols.push({ ...s, repoId: c.id, commitSha: 'bench' });
    for (const e of ast.edges) edges.push({ ...e, repoId: c.id, commitSha: 'bench' });
  }

  const { verifiedFindings } = runDeterministicNegativeControlVerifier({
    files: collected,
    symbols,
    findings: rawFindings,
  });

  const graph = buildWholeCodebaseGraph({
    files: collected,
    symbols,
    edges,
    findings: verifiedFindings,
  });

  const attack = buildAttackChains({
    files: collected,
    symbols,
    edges,
    blastByFile: graph.blastByFile,
    findings: verifiedFindings,
  });

  const vaccined = attachVerifiedVaccinePatches({
    files: collected,
    symbols,
    findings: verifiedFindings,
  });

  const rulesTriggered = [...new Set(verifiedFindings.map((f) => f.ruleId))];
  const detected = c.expectedRuleIds
    ? c.expectedRuleIds.every((id) => rulesTriggered.includes(id))
    : verifiedFindings.length > 0;

  let outcome: CaseOutcome['outcome'];
  if (c.expectedVulnerable) outcome = detected ? 'TP' : 'FN';
  else outcome = verifiedFindings.length > 0 ? 'FP' : 'TN';

  if (c.expectVaccineVerified) {
    vaccineExpected += 1;
    if (vaccined.verifiedCount > 0) vaccinePassed += 1;
  }
  if (c.expectAttackChain) {
    attackChainExpected += 1;
    if (attack.chains.length > 0) attackChainPassed += 1;
  }

  outcomes.push({
    id: c.id,
    title: c.title,
    category: c.category,
    expectedVulnerable: c.expectedVulnerable,
    detected,
    outcome,
    findingsCount: verifiedFindings.length,
    rulesTriggered,
    attackChainsCount: attack.chains.length,
    vaccineVerifiedCount: vaccined.verifiedCount,
    elapsedMs: Date.now() - t0,
  });
}

const totalMs = Date.now() - startedAt;
const tp = outcomes.filter((o) => o.outcome === 'TP').length;
const fn = outcomes.filter((o) => o.outcome === 'FN').length;
const fp = outcomes.filter((o) => o.outcome === 'FP').length;
const tn = outcomes.filter((o) => o.outcome === 'TN').length;

const recall = tp + fn > 0 ? Number(((tp / (tp + fn)) * 100).toFixed(2)) : 0;
const precision = tp + fp > 0 ? Number(((tp / (tp + fp)) * 100).toFixed(2)) : 0;
const f1 = precision + recall > 0 ? Number(((2 * precision * recall) / (precision + recall)).toFixed(2)) : 0;
const vaccinePassRate =
  vaccineExpected > 0 ? Number(((vaccinePassed / vaccineExpected) * 100).toFixed(2)) : 0;
const attackChainPassRate =
  attackChainExpected > 0 ? Number(((attackChainPassed / attackChainExpected) * 100).toFixed(2)) : 0;

const summary = {
  benchmark: 'CodeCherry-Bench v2 (Layer 1 + Negative-Control Verifier + Attack Chains + Vaccine)',
  executedAt: new Date().toISOString(),
  aiTokensSpent: 0,
  totalCases: outcomes.length,
  vulnerableCases: tp + fn,
  safeNegativeControlCases: fp + tn,
  tp,
  fn,
  fp,
  tn,
  recallPercent: recall,
  precisionPercent: precision,
  f1Percent: f1,
  vaccineVerified: `${vaccinePassed}/${vaccineExpected}`,
  vaccinePassRatePercent: vaccinePassRate,
  attackChainsVerified: `${attackChainPassed}/${attackChainExpected}`,
  attackChainPassRatePercent: attackChainPassRate,
  totalElapsedMs: totalMs,
  cases: outcomes,
};

const outPath = path.resolve('benchmarks/codecherry-bench/latest-results.json');
fs.writeFileSync(outPath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');

console.log('\n=== CodeCherry-Bench v2 Results ($0 AI Cost) ===');
console.log(`Total Cases:       ${summary.totalCases} (${summary.vulnerableCases} vulnerable, ${summary.safeNegativeControlCases} safe negative controls)`);
console.log(`TP / FN / FP / TN: ${tp} / ${fn} / ${fp} / ${tn}`);
console.log(`Recall:            ${recall}%`);
console.log(`Precision:         ${precision}%`);
console.log(`F1 Score:          ${f1}%`);
console.log(`Vaccine Verified:  ${vaccinePassed}/${vaccineExpected} (${vaccinePassRate}%)`);
console.log(`Attack Chains:     ${attackChainPassed}/${attackChainExpected} (${attackChainPassRate}%)`);
console.log(`Elapsed:           ${totalMs}ms`);
console.log(`Saved:             ${outPath}`);

const misses = outcomes.filter((o) => o.outcome === 'FN' || o.outcome === 'FP');
if (misses.length > 0) {
  console.log('\nMisses / False Positives:');
  for (const m of misses) {
    console.log(`  [${m.outcome}] ${m.id}: ${m.title} | rules=${m.rulesTriggered.join(',') || 'none'}`);
  }
}
