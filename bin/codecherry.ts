#!/usr/bin/env -S npx tsx
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { isPathAllowedByRoe, loadRoePolicyFromFiles, summarizeRoePolicy } from '../server/security/roePolicy.ts';
import { issueTrustCertificate } from '../server/security/trustCertificate.ts';
import { scanForAiSlop } from '../server/stage1/aiSlopAndReachability.ts';
import { scanFileForSast } from '../server/stage1/sastScanner.ts';
import { scanFileForSecrets } from '../server/stage1/secretScanner.ts';
import { parseFileAst } from '../server/stage2/astParser.ts';
import { buildAttackChains } from '../server/stage2/attackChainBuilder.ts';
import { buildWholeCodebaseGraph, classifySemanticStack, computeFindingRiskScore } from '../server/stage2/blastRadius.ts';
import { runPass3Synthesis } from '../server/stage4/pass3Synthesis.ts';
import { runDeterministicNegativeControlVerifier } from '../server/stage4/specialistPipeline.ts';
import { attachVerifiedVaccinePatches } from '../server/vaccine/vaccineEngine.ts';
import { runVerificationLoop } from '../server/vaccine/verifyLoop.ts';
import type { CodeEdge, CodeSymbol, CollectedFile, SeverityLevel } from '../server/types.ts';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage', 'vendor', '.codecherry-data']);
const SCAN_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.sql', '.json', '.yaml', '.yml', '.go', '.env']);
const SEVERITY_RANK: Record<SeverityLevel, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

function detectLang(p: string): string {
  const ext = path.extname(p).toLowerCase();
  if (ext === '.sql') return 'sql';
  if (ext === '.tsx') return 'tsx';
  if (ext === '.ts' || ext === '.mts' || ext === '.cts') return 'typescript';
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') return 'javascript';
  if (ext === '.jsx') return 'jsx';
  if (ext === '.py') return 'python';
  return 'text';
}

function collectLocalFiles(rootDir: string, maxFiles = 500): CollectedFile[] {
  const files: CollectedFile[] = [];
  function walk(dir: string) {
    if (files.length >= maxFiles) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (files.length >= maxFiles) return;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name).toLowerCase();
      const isDotEnv = /^\.env(\.|$)/i.test(entry.name);
      const isRoe = /^(codecherry\.roe\.json|\.codecherry\.ya?ml)$/i.test(entry.name);
      if (!SCAN_EXTS.has(ext) && !isDotEnv && !isRoe) continue;
      try {
        const st = fs.statSync(full);
        if (st.size > 300_000) continue;
        const content = fs.readFileSync(full, 'utf8');
        const rel = path.relative(rootDir, full).replace(/\\/g, '/');
        files.push({
          path: rel,
          content,
          sha256: crypto.createHash('sha256').update(content).digest('hex'),
          bytes: st.size,
          lines: content.split(/\r?\n/).length,
          language: detectLang(rel),
        });
      } catch {
        // skip unreadable file
      }
    }
  }
  walk(rootDir);
  return files;
}

function toSarif(targetDir: string, findings: ReturnType<typeof runPass3Synthesis>['findings']) {
  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'CodeCherry',
            informationUri: 'https://github.com/Dharunroshan10/codewhale',
            rules: [...new Set(findings.map((f) => f.ruleId))].map((id) => ({ id })),
          },
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : f.severity === 'MEDIUM' ? 'warning' : 'note',
          message: { text: `${f.title} — ${f.summary}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(1, f.line) },
              },
            },
          ],
          properties: {
            severity: f.severity,
            confidence: f.confidence,
            target: targetDir,
            vaccineStatus: f.vaccinePatch?.vaccineStatus ?? null,
          },
        })),
      },
    ],
  };
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];
  if (!cmd || cmd === '--help' || cmd === '-h') {
    console.log(
      'Usage:\n  codecherry scan [dir] [--json] [--sarif] [--fail-on critical|high|medium] [--vaccine]\n  codecherry verify [dir] [--iterations 3] [--json]',
    );
    process.exit(0);
  }
  if (cmd !== 'scan' && cmd !== 'verify') {
    console.error(`Unknown command "${cmd}". Expected "scan" or "verify".`);
    process.exit(1);
  }

  const targetArg = args[1] && !args[1].startsWith('--') ? args[1] : '.';
  const targetDir = path.resolve(targetArg);
  const outJson = args.includes('--json');

  if (cmd === 'verify') {
    const iterIdx = args.indexOf('--iterations');
    const maxIterations = iterIdx >= 0 ? Math.max(1, Math.min(5, Number(args[iterIdx + 1]) || 3)) : 3;
    let files = collectLocalFiles(targetDir);
    const roePolicy = loadRoePolicyFromFiles(files);
    if (roePolicy.excludedPaths.length > 0) {
      files = files.filter((f) => isPathAllowedByRoe(f.path, roePolicy));
    }
    const loopReport = await runVerificationLoop({
      files: files.map((f) => ({ path: f.path, content: f.content })),
      sourceLabel: path.basename(targetDir),
      maxIterations,
    });
    if (outJson) {
      console.log(JSON.stringify(loopReport, null, 2));
    } else {
      console.log(`\nCodeCherry Closed-Loop Verification — ${loopReport.sourceLabel}`);
      console.log(
        `Status: ${loopReport.converged ? 'CONVERGED (100% DETERMINISTIC)' : 'NEEDS REVIEW'} | Iterations: ${loopReport.iterationsExecuted} | Files: ${loopReport.filesTested}`,
      );
      console.log(
        `Score: ${loopReport.initialScore}/100 -> Projected after verified fixes: ${loopReport.projectedScoreAfterFixes}/100`,
      );
      console.log(
        `Confirmed Real: ${loopReport.confirmedRealCount} | Verified Auto-Fixes: ${loopReport.autoFixedAndVerifiedCount} | Manual Fixes Needed: ${loopReport.manualFixRequiredCount} | False Positives Refuted: ${loopReport.refutedFalsePositiveCount} | Regressions: ${loopReport.regressionsIntroduced}`,
      );
      console.log(
        `Stability Hash Match: ${loopReport.stabilityCheck.deterministic ? 'PASS' : 'MISMATCH'} (${loopReport.stabilityCheck.pass1Hash})`,
      );
      for (const step of loopReport.iterationLogs) {
        console.log(`  [Pass ${step.iteration} · ${step.phase}] ${step.summary}`);
      }
    }
    process.exit(loopReport.converged ? 0 : 1);
  }

  const outSarif = args.includes('--sarif');
  const includeVaccine = args.includes('--vaccine') || true;
  const failOnIdx = args.indexOf('--fail-on');
  const failOnRaw = failOnIdx >= 0 ? (args[failOnIdx + 1] || '').toUpperCase() : '';
  const failThreshold =
    failOnRaw === 'CRITICAL' || failOnRaw === 'HIGH' || failOnRaw === 'MEDIUM'
      ? (failOnRaw as SeverityLevel)
      : null;

  let files = collectLocalFiles(targetDir);
  const roePolicy = loadRoePolicyFromFiles(files);
  let blockedCount = 0;
  if (roePolicy.excludedPaths.length > 0) {
    const allowed = files.filter((f) => isPathAllowedByRoe(f.path, roePolicy));
    blockedCount = files.length - allowed.length;
    files = allowed;
  }

  const rawFindings = [
    ...files.flatMap((f) => [
      ...scanFileForSecrets(f.path, f.content),
      ...scanFileForSast(f.path, f.content, 'deep'),
    ]),
  ];

  const knownPaths = new Set(files.map((f) => f.path));
  const symbols: CodeSymbol[] = [];
  const edges: CodeEdge[] = [];
  for (const f of files) {
    const ast = parseFileAst(f, knownPaths);
    for (const s of ast.symbols) symbols.push({ ...s, repoId: targetDir, commitSha: 'cli' });
    for (const e of ast.edges) edges.push({ ...e, repoId: targetDir, commitSha: 'cli' });
  }

  const slop = scanForAiSlop({ files, symbols });
  const { verifiedFindings } = runDeterministicNegativeControlVerifier({
    files,
    symbols,
    findings: [...rawFindings, ...slop],
  });

  const graph = buildWholeCodebaseGraph({ files, symbols, edges, findings: verifiedFindings });
  const enriched = verifiedFindings.map((f) => {
    const blast = graph.blastByFile.get(f.file);
    return {
      ...f,
      blastRadiusCount: blast?.downstreamFiles.length ?? 0,
      blastRadiusFiles: blast?.downstreamFiles.slice(0, 15) ?? [],
      findingRiskScore: computeFindingRiskScore({ finding: f, blast }),
      semanticStack: blast?.stack ?? classifySemanticStack(f.file, f.category),
    };
  });

  const vaccined = includeVaccine
    ? attachVerifiedVaccinePatches({ files, symbols, findings: enriched })
    : { findings: enriched, verifiedCount: 0 };

  const synthesized = runPass3Synthesis({
    candidates: vaccined.findings,
    falsePositiveKeys: new Set(),
    confidenceOverrides: new Map(),
  });

  const attackChains = buildAttackChains({
    files,
    symbols,
    edges,
    blastByFile: graph.blastByFile,
    findings: synthesized.findings,
  });

  const cert = issueTrustCertificate({
    auditId: `cli-${crypto.createHash('sha1').update(targetDir).digest('hex').slice(0, 8)}`,
    targetLabel: path.basename(targetDir),
    commitSha: 'local-cli',
    score: synthesized.score,
    counts: synthesized.counts,
    attackChainCount: attackChains.chains.length,
    verifiedFixesCount: vaccined.verifiedCount,
  });

  const payload = {
    tool: 'CodeCherry v2',
    target: targetDir,
    filesScanned: files.length,
    score: synthesized.score,
    grade: cert.grade,
    status: cert.status,
    counts: synthesized.counts,
    attackChains: attackChains.chains,
    vaccineVerifiedCount: vaccined.verifiedCount,
    roePolicy: summarizeRoePolicy(roePolicy, blockedCount),
    trustCertificate: cert,
    findings: synthesized.findings,
  };

  if (outSarif) {
    console.log(JSON.stringify(toSarif(targetDir, synthesized.findings), null, 2));
  } else if (outJson) {
    console.log(JSON.stringify(payload, null, 2));
  } else {
    console.log(`\nCodeCherry Security Scan — ${path.basename(targetDir)}`);
    console.log(`Score: ${payload.score}/100 (Grade ${cert.grade} · ${cert.status})`);
    console.log(
      `Files: ${files.length} | Critical: ${payload.counts.CRITICAL} | High: ${payload.counts.HIGH} | Medium: ${payload.counts.MEDIUM} | Low: ${payload.counts.LOW}`,
    );
    console.log(`Attack Chains: ${attackChains.chains.length} | Vaccine Verified Fixes: ${vaccined.verifiedCount}`);
    for (const f of synthesized.findings.slice(0, 12)) {
      const vTag = f.vaccinePatch?.vaccineStatus === 'VACCINE_VERIFIED' ? ' [VACCINE VERIFIED]' : '';
      console.log(`  [${f.severity}] ${f.title} — ${f.file}:${f.line}${vTag}`);
    }
  }

  if (failThreshold) {
    const thresholdRank = SEVERITY_RANK[failThreshold];
    const breached = synthesized.findings.some((f) => SEVERITY_RANK[f.severity] >= thresholdRank);
    if (breached) process.exit(1);
  }
}

void main();
