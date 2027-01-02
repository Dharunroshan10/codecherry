import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { runVerificationLoop, type VerificationLoopReport } from '../server/vaccine/verifyLoop.ts';

interface GateOutcome {
  name: string;
  passed: boolean;
  elapsedMs: number;
  summary: string;
  errorDetail?: string;
}

const ENGINE_TEST_FILES = [
  'server/__tests__/auditEngine.test.ts',
  'server/__tests__/productionApi.test.ts',
  'server/__tests__/flagshipFeatures.test.ts',
  'server/__tests__/githubPrAutomation.test.ts',
  'server/__tests__/hybridArchitecture.test.ts',
  'server/__tests__/securityHardening.test.ts',
  'server/__tests__/liveAnalyzer.test.ts',
  'server/__tests__/sovereignV2.test.ts',
  'server/__tests__/dodoBilling.test.ts',
];

const IGNORE_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.relaycode',
  '.codecherry-data',
  '__tests__',
  'coverage',
]);

function runNodeCommand(label: string, args: string[]): GateOutcome & { stdout: string; stderr: string } {
  const t0 = Date.now();
  const proc = spawnSync(process.execPath, args, {
    cwd: process.cwd(),
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
  const elapsedMs = Date.now() - t0;
  const stdout = proc.stdout || '';
  const stderr = proc.stderr || '';
  const combined = `${stdout}\n${stderr}`.trim();
  const passed = proc.status === 0;

  return {
    name: label,
    passed,
    elapsedMs,
    summary: passed ? `Passed in ${(elapsedMs / 1000).toFixed(2)}s` : `Failed (exit ${proc.status ?? 'null'})`,
    errorDetail: passed ? undefined : combined.slice(-1600),
    stdout,
    stderr,
  };
}

function collectSourceSnapshot(dirs: string[]): Array<{ path: string; content: string }> {
  const files: Array<{ path: string; content: string }> = [];
  const root = process.cwd();
  const allowedExt = new Set(['.ts', '.tsx', '.js', '.jsx', '.sql']);

  function walk(dir: string) {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (IGNORE_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (!entry.isFile()) continue;
      if (!allowedExt.has(path.extname(entry.name).toLowerCase())) continue;
      if (/\.(?:test|spec)\./i.test(entry.name)) continue;
      try {
        const stat = fs.statSync(full);
        if (stat.size > 240_000) continue;
        const content = fs.readFileSync(full, 'utf8');
        const rel = path.relative(root, full).replace(/\\/g, '/');
        files.push({ path: rel, content });
      } catch {
        // skip unreadable
      }
    }
  }

  for (const d of dirs) {
    walk(path.join(root, d));
  }
  return files;
}

async function main() {
  const args = process.argv.slice(2);
  const quick = args.includes('--quick');
  const jsonOut = args.includes('--json');
  const roundsIdx = args.indexOf('--rounds');
  const rounds =
    roundsIdx >= 0 ? Math.max(2, Math.min(5, Number(args[roundsIdx + 1]) || 2)) : 2;

  const tscBin = path.resolve('node_modules/typescript/bin/tsc');
  const viteBin = path.resolve('node_modules/vite/bin/vite.js');
  const tsxBin = path.resolve('node_modules/tsx/dist/cli.mjs');

  const gates: GateOutcome[] = [];

  if (!jsonOut) {
    console.log(`\nCodeCherry Local Verification Loop (${quick ? 'quick' : 'full'}, ${rounds} convergence rounds)\n`);
  }

  // Gate 1: Server TypeScript check
  gates.push(runNodeCommand('Server TypeScript (tsconfig.server.json)', [tscBin, '-p', 'tsconfig.server.json', '--noEmit']));

  // Gate 2: Vercel Serverless NodeNext contract check
  gates.push(
    runNodeCommand('Serverless API Contract (NodeNext)', [
      tscBin,
      '--ignoreConfig',
      '--noEmit',
      '--module',
      'NodeNext',
      '--moduleResolution',
      'NodeNext',
      '--target',
      'ES2022',
      '--allowImportingTsExtensions',
      '--skipLibCheck',
      'api/auth.ts',
      'api/engine.ts',
      'api/billing.ts',
    ]),
  );

  // Gate 3: Frontend tsc + Vite production build (full mode)
  if (!quick) {
    const feTsc = runNodeCommand('Frontend TypeScript (tsc --noEmit)', [tscBin, '--noEmit']);
    gates.push(feTsc);
    if (feTsc.passed) {
      gates.push(runNodeCommand('Frontend Production Build (Vite)', [viteBin, 'build']));
    }
  }

  // Gate 4: Engine Unit & Integration Test Suite (full mode)
  if (!quick) {
    const testRun = runNodeCommand('Engine Test Suite (test:engine)', [tsxBin, '--test', ...ENGINE_TEST_FILES]);
    const combined = `${testRun.stdout}\n${testRun.stderr}`;
    const passMatch = combined.match(/ℹ\s+pass\s+(\d+)/);
    const failMatch = combined.match(/ℹ\s+fail\s+(\d+)/);
    const skipMatch = combined.match(/ℹ\s+skipped\s+(\d+)/);
    const passedCount = passMatch ? Number(passMatch[1]) : 0;
    const failedCount = failMatch ? Number(failMatch[1]) : testRun.passed ? 0 : 1;
    const skippedCount = skipMatch ? Number(skipMatch[1]) : 0;

    if (testRun.passed && failedCount === 0 && skippedCount === 0 && passedCount > 0) {
      testRun.summary = `${passedCount}/${passedCount} passed (0 failed, 0 skipped) in ${(testRun.elapsedMs / 1000).toFixed(2)}s`;
    } else if (testRun.passed && (failedCount > 0 || passedCount === 0)) {
      testRun.passed = false;
      testRun.summary = `Unexpected test summary (pass=${passedCount}, fail=${failedCount}, skipped=${skippedCount})`;
    }
    gates.push(testRun);
  }

  // Gate 5: 32-Case Precision / Recall Benchmark Gate
  const benchRun = runNodeCommand('32-Case Precision/Recall Benchmark', [
    tsxBin,
    'benchmarks/codecherry-bench/runBenchmark.ts',
  ]);
  if (benchRun.passed) {
    try {
      const benchJson = JSON.parse(
        fs.readFileSync(path.resolve('benchmarks/codecherry-bench/latest-results.json'), 'utf8'),
      ) as {
        totalCases: number;
        tp: number;
        fn: number;
        fp: number;
        tn: number;
        recallPercent: number;
        precisionPercent: number;
        f1Percent: number;
        vaccinePassRatePercent: number;
      };
      const perfect =
        benchJson.fn === 0 &&
        benchJson.fp === 0 &&
        benchJson.recallPercent === 100 &&
        benchJson.precisionPercent === 100 &&
        benchJson.f1Percent === 100;
      benchRun.passed = perfect;
      benchRun.summary = `${benchJson.tp}/${benchJson.tp + benchJson.fn} TP · ${benchJson.tn}/${benchJson.tn + benchJson.fp} TN · F1=${benchJson.f1Percent}% · Vaccine=${benchJson.vaccinePassRatePercent}%`;
    } catch (err) {
      benchRun.passed = false;
      benchRun.summary = `Unable to validate benchmark JSON: ${err instanceof Error ? err.message : String(err)}`;
    }
  }
  gates.push(benchRun);

  // Gate 6: Multi-Round Closed-Loop Self-Verification Convergence Check (api/ + src/)
  const tLoop0 = Date.now();
  const snapshot = collectSourceSnapshot(['api', 'src']);
  const roundReports: VerificationLoopReport[] = [];
  const hashes: string[] = [];
  let loopError: string | undefined;

  try {
    for (let r = 1; r <= rounds; r++) {
      const rep = await runVerificationLoop({
        files: snapshot,
        sourceLabel: 'api/ + src/',
        maxIterations: 3,
      });
      roundReports.push(rep);
      hashes.push(rep.stabilityCheck.pass1Hash);
    }

    const allSameHash = hashes.every((h) => h === hashes[0]);
    const allDeterministic = roundReports.every((r) => r.converged && r.stabilityCheck.deterministic);
    const securityHits = roundReports[0].findingProofs.filter(
      (f) => f.status !== 'REFUTED_FALSE_POSITIVE' && !f.ruleId.startsWith('slop-'),
    );

    const passed = allSameHash && allDeterministic && securityHits.length === 0;
    gates.push({
      name: `Closed-Loop Convergence (${rounds} rounds on api/ + src/)`,
      passed,
      elapsedMs: Date.now() - tLoop0,
      summary: passed
        ? `Converged (${snapshot.length} files, ${rounds} identical hashes ${hashes[0]}, 0 security/SAST regressions)`
        : `Drift or security hit detected: deterministic=${allDeterministic}, sameHash=${allSameHash}, hits=${securityHits.map((h) => `${h.file}:${h.line}:${h.ruleId}`).join(', ')}`,
      errorDetail: passed ? undefined : JSON.stringify(securityHits, null, 2),
    });
  } catch (err) {
    loopError = err instanceof Error ? err.message : String(err);
    gates.push({
      name: `Closed-Loop Convergence (${rounds} rounds on api/ + src/)`,
      passed: false,
      elapsedMs: Date.now() - tLoop0,
      summary: `Error: ${loopError}`,
      errorDetail: loopError,
    });
  }

  const allPassed = gates.every((g) => g.passed);

  if (jsonOut) {
    console.log(
      JSON.stringify(
        {
          converged: allPassed,
          rounds,
          quick,
          gates: gates.map(({ name, passed, elapsedMs, summary, errorDetail }) => ({
            name,
            passed,
            elapsedMs,
            summary,
            ...(errorDetail ? { errorDetail } : {}),
          })),
        },
        null,
        2,
      ),
    );
  } else {
    for (const g of gates) {
      const tag = g.passed ? '[PASS]' : '[FAIL]';
      console.log(`${tag} ${g.name}`);
      console.log(`       ${g.summary}`);
      if (!g.passed && g.errorDetail) {
        console.log(`       Details:\n${g.errorDetail}`);
      }
    }
    console.log('\n------------------------------------------------------------');
    console.log(
      allPassed
        ? `VERDICT: CONVERGED & VERIFIED ACCURATE (${gates.filter((g) => g.passed).length}/${gates.length} gates passed)`
        : `VERDICT: FAILED (${gates.filter((g) => !g.passed).length} gate(s) need attention)`,
    );
    console.log('------------------------------------------------------------\n');
  }

  process.exit(allPassed ? 0 : 1);
}

void main();
