import crypto from 'node:crypto';
import { classifyManifestKind, detectLanguage } from '../ingestion/fileMetadata.ts';
import { fetchPublicGitHubRepoViaApi } from '../ingestion/githubApiFetcher.ts';
import { scanForAiSlop } from '../stage1/aiSlopAndReachability.ts';
import { scanDependencies } from '../stage1/dependencyScanner.ts';
import { scanFileForSast } from '../stage1/sastScanner.ts';
import { scanFileForSecrets } from '../stage1/secretScanner.ts';
import { parseFileAst } from '../stage2/astParser.ts';
import { runPass3Synthesis } from '../stage4/pass3Synthesis.ts';
import { runDeterministicNegativeControlVerifier } from '../stage4/specialistPipeline.ts';
import type {
  CodeSymbol,
  CollectedFile,
  ManifestFile,
  NormalizedFinding,
  SeverityLevel,
  ToolTarget,
} from '../types.ts';
import { generateVaccinePatch, verifyVaccinePatch } from './vaccineEngine.ts';

export interface VerificationLoopIterationLog {
  iteration: number;
  phase: 'initial_audit' | 'patch_and_rescan' | 'stability_check';
  summary: string;
  remainingFindings: number;
  patchedCount: number;
  regressions: number;
  score: number;
}

export interface VerificationFindingProof {
  id: string;
  fingerprint: string;
  ruleId: string;
  severity: SeverityLevel;
  file: string;
  line: number;
  title: string;
  status: 'VERIFIED_FIX_PASSES_RESCAN' | 'CONFIRMED_NEEDS_MANUAL_FIX' | 'REFUTED_FALSE_POSITIVE';
  iterationVerified: number | null;
  proofNote: string;
  unifiedDiff: string | null;
}

export interface VerificationLoopReport {
  converged: boolean;
  executedAt: string;
  sourceLabel: string;
  filesTested: number;
  iterationsExecuted: number;
  maxIterations: number;
  initialScore: number;
  projectedScoreAfterFixes: number;
  initialCounts: Record<SeverityLevel, number>;
  projectedCounts: Record<SeverityLevel, number>;
  confirmedRealCount: number;
  refutedFalsePositiveCount: number;
  autoFixedAndVerifiedCount: number;
  manualFixRequiredCount: number;
  regressionsIntroduced: number;
  stabilityCheck: {
    deterministic: boolean;
    pass1Hash: string;
    pass2Hash: string;
  };
  iterationLogs: VerificationLoopIterationLog[];
  findingProofs: VerificationFindingProof[];
}

export interface VerifyLoopInput {
  files?: Array<{ path: string; content: string }>;
  repoUrl?: string;
  gitRef?: string;
  githubToken?: string | null;
  selectedPaths?: string[];
  sourceLabel?: string;
  maxIterations?: number;
  targetTool?: ToolTarget;
}

function normalizeFilesAndManifests(rawFiles: Array<{ path: string; content: string }>): {
  files: CollectedFile[];
  manifests: ManifestFile[];
} {
  const files: CollectedFile[] = [];
  const manifests: ManifestFile[] = [];
  const maxFiles = 120;
  const maxFileBytes = 260_000;

  for (const raw of rawFiles.slice(0, maxFiles)) {
    const cleanPath = raw.path.replace(/\\/g, '/').replace(/^\/+/, '');
    if (!cleanPath || typeof raw.content !== 'string') continue;
    const bytes = Buffer.byteLength(raw.content, 'utf8');
    if (bytes > maxFileBytes) continue;
    const lines = raw.content.split(/\r?\n/).length;
    const sha256 = crypto.createHash('sha256').update(raw.content).digest('hex');
    files.push({
      path: cleanPath,
      content: raw.content,
      sha256,
      bytes,
      lines,
      language: detectLanguage(cleanPath),
    });
    const manifestKind = classifyManifestKind(cleanPath);
    if (manifestKind) {
      manifests.push({ path: cleanPath, content: raw.content, kind: manifestKind });
    }
  }

  return { files, manifests };
}

async function runDeterministicAuditPass(params: {
  files: CollectedFile[];
  manifests: ManifestFile[];
}) {
  const { files, manifests } = params;
  const knownPaths = new Set(files.map((f) => f.path));
  const symbols: CodeSymbol[] = [];

  for (const f of files) {
    const ast = parseFileAst(f, knownPaths);
    for (const sym of ast.symbols) {
      symbols.push({ ...sym, repoId: 'verify-loop', commitSha: 'local' });
    }
  }

  const secretHits = files.flatMap((f) => scanFileForSecrets(f.path, f.content));
  const sastHits = files.flatMap((f) => scanFileForSast(f.path, f.content, 'deep'));
  const depScan = await scanDependencies(manifests, null);
  const slopHits = scanForAiSlop({ files, symbols });

  const rawCandidates = [...secretHits, ...sastHits, ...depScan.findings, ...slopHits];
  const { verifiedFindings, refutedFindings } = runDeterministicNegativeControlVerifier({
    files,
    symbols,
    findings: rawCandidates,
  });

  const synthesized = runPass3Synthesis({
    candidates: verifiedFindings,
    falsePositiveKeys: new Set(),
    confidenceOverrides: new Map(),
  });

  return {
    symbols,
    refutedFindings,
    score: synthesized.score,
    counts: synthesized.counts,
    findings: synthesized.findings,
  };
}

function hashAuditPass(score: number, counts: Record<SeverityLevel, number>, findings: NormalizedFinding[]): string {
  const canonical = JSON.stringify({
    score,
    counts,
    items: findings.map((f) => `${f.fingerprint}:${f.ruleId}:${f.file}:${f.line}:${f.severity}`),
  });
  return crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 16);
}

/**
 * Closed-Loop Verification Engine ($0 AI cost):
 * Pass 1: Independent re-audit & negative-control verification
 * Pass 2..N: Iterative in-memory surgical patching + full file re-scan convergence
 * Final Pass: Independent stability invariance check confirming 100% deterministic output
 */
export async function runVerificationLoop(input: VerifyLoopInput): Promise<VerificationLoopReport> {
  const maxIterations = Math.max(1, Math.min(5, input.maxIterations ?? 3));

  let files: CollectedFile[] = [];
  let manifests: ManifestFile[] = [];
  let sourceLabel = input.sourceLabel?.trim() || 'Codebase Verification';

  if (input.files && input.files.length > 0) {
    const normalized = normalizeFilesAndManifests(input.files);
    files = normalized.files;
    manifests = normalized.manifests;
  } else if (input.repoUrl) {
    const fetched = await fetchPublicGitHubRepoViaApi({
      repoUrl: input.repoUrl,
      gitRef: input.gitRef,
      githubToken: input.githubToken,
      selectedPaths: input.selectedPaths,
    });
    files = fetched.files;
    manifests = fetched.manifests;
    if (!input.sourceLabel) sourceLabel = fetched.sourceLabel;
  } else {
    throw new Error('Provide either source files or a repository URL to run the verification loop.');
  }

  if (files.length === 0) {
    throw new Error('No scannable source files available for verification loop.');
  }

  // Pass 1: Initial audit & negative-control proof
  const pass1 = await runDeterministicAuditPass({ files, manifests });
  const pass1Hash = hashAuditPass(pass1.score, pass1.counts, pass1.findings);

  const iterationLogs: VerificationLoopIterationLog[] = [
    {
      iteration: 1,
      phase: 'initial_audit',
      summary: `Confirmed ${pass1.findings.length} finding(s) across ${files.length} file(s); refuted ${pass1.refutedFindings.length} negative-control false positive(s).`,
      remainingFindings: pass1.findings.length,
      patchedCount: 0,
      regressions: 0,
      score: pass1.score,
    },
  ];

  // Mutable working snapshot for iterative patch -> re-scan convergence loop
  const workingFiles: CollectedFile[] = files.map((f) => ({ ...f }));
  let workingManifests: ManifestFile[] = manifests.map((m) => ({ ...m }));

  const proofByFingerprint = new Map<string, VerificationFindingProof>();

  for (const refuted of pass1.refutedFindings) {
    proofByFingerprint.set(refuted.fingerprint, {
      id: refuted.id,
      fingerprint: refuted.fingerprint,
      ruleId: refuted.ruleId,
      severity: refuted.severity,
      file: refuted.file,
      line: refuted.line,
      title: refuted.title,
      status: 'REFUTED_FALSE_POSITIVE',
      iterationVerified: null,
      proofNote: refuted.verifierVerdict?.refutedReason || 'Refuted by negative-control check.',
      unifiedDiff: null,
    });
  }

  let totalAutoFixed = 0;
  let regressionsIntroduced = 0;
  let iterationsExecuted = 1;
  let currentPass = pass1;

  for (let iter = 1; iter <= maxIterations; iter++) {
    if (currentPass.findings.length === 0) break;

    const workingFileMap = new Map(workingFiles.map((f, idx) => [f.path, idx]));
    const touchedFilesThisIter = new Set<string>();
    const unpatchableKeys = new Set<string>();
    let patchedThisIter = 0;
    let regressionsThisIter = 0;

    for (const finding of currentPass.findings) {
      // Apply at most one surgical patch per file per iteration so stacked line shifts re-sync cleanly
      if (touchedFilesThisIter.has(finding.file)) continue;
      if (unpatchableKeys.has(`${finding.file}:${finding.ruleId}:${finding.line}`)) continue;

      const idx = workingFileMap.get(finding.file);
      if (idx === undefined) continue;
      const targetFile = workingFiles[idx];

      const generated = generateVaccinePatch({ finding, file: targetFile });
      if (!generated) {
        unpatchableKeys.add(`${finding.file}:${finding.ruleId}:${finding.line}`);
        continue;
      }

      const check = verifyVaccinePatch({
        finding,
        originalFile: targetFile,
        patchedContent: generated.patchedContent,
        allSymbols: currentPass.symbols,
      });

      if (!check.verified) {
        regressionsThisIter += check.newCriticalOrHigh;
        regressionsIntroduced += check.newCriticalOrHigh;
        unpatchableKeys.add(`${finding.file}:${finding.ruleId}:${finding.line}`);
        continue;
      }

      // Commit verified patch to mutable workspace for next re-scan iteration
      workingFiles[idx] = {
        ...targetFile,
        content: generated.patchedContent,
        lines: generated.patchedContent.split(/\r?\n/).length,
        sha256: crypto.createHash('sha256').update(generated.patchedContent).digest('hex'),
      };
      workingManifests = workingFiles
        .map((wf) => {
          const kind = classifyManifestKind(wf.path);
          return kind ? { path: wf.path, content: wf.content, kind } : null;
        })
        .filter((m): m is ManifestFile => m !== null);

      touchedFilesThisIter.add(finding.file);
      patchedThisIter += 1;
      totalAutoFixed += 1;

      proofByFingerprint.set(finding.fingerprint, {
        id: finding.id,
        fingerprint: finding.fingerprint,
        ruleId: finding.ruleId,
        severity: finding.severity,
        file: finding.file,
        line: finding.line,
        title: finding.title,
        status: 'VERIFIED_FIX_PASSES_RESCAN',
        iterationVerified: iter,
        proofNote: check.notes,
        unifiedDiff: generated.patch.unifiedDiff,
      });
    }

    if (patchedThisIter === 0) break;

    iterationsExecuted += 1;
    currentPass = await runDeterministicAuditPass({
      files: workingFiles,
      manifests: workingManifests,
    });

    iterationLogs.push({
      iteration: iterationsExecuted,
      phase: 'patch_and_rescan',
      summary: `Applied ${patchedThisIter} surgical patch(es) and re-scanned ${workingFiles.length} file(s): score ${currentPass.score}/100, ${currentPass.findings.length} finding(s) remaining.`,
      remainingFindings: currentPass.findings.length,
      patchedCount: patchedThisIter,
      regressions: regressionsThisIter,
      score: currentPass.score,
    });
  }

  // Record remaining initial findings requiring manual developer/review action
  for (const finding of pass1.findings) {
    if (!proofByFingerprint.has(finding.fingerprint)) {
      proofByFingerprint.set(finding.fingerprint, {
        id: finding.id,
        fingerprint: finding.fingerprint,
        ruleId: finding.ruleId,
        severity: finding.severity,
        file: finding.file,
        line: finding.line,
        title: finding.title,
        status: 'CONFIRMED_NEEDS_MANUAL_FIX',
        iterationVerified: null,
        proofNote:
          finding.verifierVerdict?.negativeControlNotes ||
          'Confirmed across AST and Stage 1 rules; requires manual or AI-assisted fix verification.',
        unifiedDiff: null,
      });
    }
  }

  // Final Pass: Independent clean determinism check against untouched source files
  const pass2 = await runDeterministicAuditPass({ files, manifests });
  const pass2Hash = hashAuditPass(pass2.score, pass2.counts, pass2.findings);
  const deterministic = pass1Hash === pass2Hash;
  const converged = deterministic && regressionsIntroduced === 0;

  iterationsExecuted += 1;
  iterationLogs.push({
    iteration: iterationsExecuted,
    phase: 'stability_check',
    summary: deterministic
      ? `Stability check passed: independent clean re-run matched bit-for-bit (hash ${pass1Hash}).`
      : `Stability drift detected between Pass 1 (${pass1Hash}) and clean re-run (${pass2Hash}).`,
    remainingFindings: currentPass.findings.length,
    patchedCount: 0,
    regressions: regressionsIntroduced,
    score: currentPass.score,
  });

  const proofs = [...proofByFingerprint.values()];
  const manualFixRequiredCount = proofs.filter((p) => p.status === 'CONFIRMED_NEEDS_MANUAL_FIX').length;

  return {
    converged,
    executedAt: new Date().toISOString(),
    sourceLabel,
    filesTested: files.length,
    iterationsExecuted,
    maxIterations,
    initialScore: pass1.score,
    projectedScoreAfterFixes: currentPass.score,
    initialCounts: pass1.counts,
    projectedCounts: currentPass.counts,
    confirmedRealCount: pass1.findings.length,
    refutedFalsePositiveCount: pass1.refutedFindings.length,
    autoFixedAndVerifiedCount: totalAutoFixed,
    manualFixRequiredCount,
    regressionsIntroduced,
    stabilityCheck: {
      deterministic,
      pass1Hash,
      pass2Hash,
    },
    iterationLogs,
    findingProofs: proofs,
  };
}
