import fs from 'node:fs/promises';
import path from 'node:path';
import {
  detectLanguage,
  hasBinaryNullBytes,
  isScannableFileName,
  MAX_FILE_BYTES,
  sha256Text,
} from '../ingestion/fileCollector.ts';
import { normalizeRepoId } from '../ingestion/gitIngestor.ts';
import { computeSuppressionHash, loadRepoRules } from '../ingestion/repoRulesLoader.ts';
import type { EmitFn } from '../pipeline/auditPipeline.ts';
import { cleanupSandbox, createEphemeralSandbox } from '../security/archiveSandbox.ts';
import { safeLog, scrubSecrets } from '../security/logScrubber.ts';
import {
  computeEntrypointReachability,
  scanForAiSlop,
  verifyReachabilityWithLlm,
} from '../stage1/aiSlopAndReachability.ts';
import { runStage1Deterministic } from '../stage1/index.ts';
import { parseFileAst } from '../stage2/astParser.ts';
import {
  buildWholeCodebaseGraph,
  classifySemanticStack,
  computeFindingRiskScore,
} from '../stage2/blastRadius.ts';
import { chunkFileByAst } from '../stage2/chunker.ts';
import { detectLlmConfig } from '../stage4/llmRouter.ts';
import { runPass3Synthesis } from '../stage4/pass3Synthesis.ts';
import type { AuditDatabase } from '../storage/database.ts';
import type {
  AuditReport,
  CodeChunk,
  CodeEdge,
  CodeSymbol,
  CollectedFile,
  LlmTelemetry,
  ManifestFile,
  PrAuditJob,
  SkippedBreakdown,
} from '../types.ts';
import type { GithubAppClient, ReviewComment } from './githubApp.ts';
import type { GithubStore } from './githubStore.ts';
import {
  buildInlineCommentBody,
  buildPrSummaryMarkdown,
  conclusionForRun,
  parsePatchAddedLines,
  PR_SUMMARY_MARKER,
} from './prComment.ts';

const MAX_PR_FILES = 60;
const MAX_INLINE_COMMENTS = 15;

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.vercel',
  '.turbo',
  'coverage',
  'vendor',
  '__pycache__',
  '.venv',
  'venv',
  'target',
  '.secondread-data',
  '.cache',
  'out',
]);

const LOCKFILE_NAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lockb',
  'bun.lock',
  'composer.lock',
  'cargo.lock',
  'poetry.lock',
  'pipfile.lock',
  'gemfile.lock',
  'go.sum',
]);

const RULE_FILES = ['AGENTS.md', 'CLAUDE.md', '.auditrules.yaml', '.auditrules.yml'];

function isIgnoredPath(relPosix: string): boolean {
  const parts = relPosix.split('/');
  for (let i = 0; i < parts.length - 1; i++) {
    if (IGNORED_DIRS.has(parts[i].toLowerCase())) return true;
  }
  const base = parts[parts.length - 1].toLowerCase();
  if (LOCKFILE_NAMES.has(base)) return true;
  if (base.endsWith('.min.js') || base.endsWith('.min.css') || base.endsWith('.map')) return true;
  return false;
}

function nearAddedLine(addedLines: Set<number>, line: number, fileStatus: string): boolean {
  if (addedLines.size === 0) return true;
  if (fileStatus === 'added') return true;
  for (let d = -2; d <= 2; d++) {
    if (addedLines.has(line + d)) return true;
  }
  return false;
}

export async function executePrAuditJob(deps: {
  auditId: string;
  db: AuditDatabase;
  githubStore: GithubStore;
  githubClient: GithubAppClient;
  job: PrAuditJob;
  emit: EmitFn;
}): Promise<void> {
  const { auditId, db, githubStore, githubClient, job, emit } = deps;
  const existing = db.getReport(auditId);
  if (!existing) throw new Error(`Audit record not found for PR job: ${auditId}`);

  const repoId = normalizeRepoId(`https://github.com/${job.repoFullName}`);
  let checkRunId: number | null = null;
  let rulesSandboxDir: string | null = null;

  const llmConfig = detectLlmConfig();
  const telemetry: LlmTelemetry = {
    provider: llmConfig.provider,
    fastModel: llmConfig.fastModel,
    reasoningModel: llmConfig.reasoningModel,
    llmStatus: llmConfig.provider === 'none' ? 'fallback_no_key' : 'live',
    pass1Calls: 0,
    pass2Calls: 0,
    pass3Calls: 0,
    promptTokens: 0,
    completionTokens: 0,
    notes: [],
  };

  try {
    githubStore.updateRun(job.runId, { status: 'scanning', errorMessage: null });
    db.updateRun({
      ...existing,
      repoId,
      commitSha: job.headSha,
      baseSha: job.baseSha ?? null,
      status: 'running',
      updatedAt: new Date().toISOString(),
    });
    emit({
      type: 'stage',
      stage: 'ingestion',
      label: `Fetching changed files for ${job.repoFullName}#${job.prNumber}...`,
      percent: 10,
    });

    // Open initial in_progress Check Run on the commit
    checkRunId = await githubClient.createCheckRun(job.installationId, job.owner, job.repo, {
      headSha: job.headSha,
      status: 'in_progress',
      title: 'Scanning changed PR files...',
      summary: `CodeCherry is running deterministic static checks, Blast Radius analysis, and reachability triage on PR #${job.prNumber} (\`${job.headSha.slice(0, 7)}\`).`,
    });
    githubStore.updateRun(job.runId, { checkRunId });

    // Fetch PR changed files and strictly exclude ignored/removed/oversized/lockfiles
    const prFiles = await githubClient.listPullRequestFiles(
      job.installationId,
      job.owner,
      job.repo,
      job.prNumber,
    );

    const skipped: SkippedBreakdown = {
      gitignore: 0,
      lockfile: 0,
      vendored: 0,
      binary: 0,
      minified: 0,
      oversized: 0,
      capExceeded: 0,
    };

    const candidateFiles = [];
    const addedLinesByFile = new Map<string, Set<number>>();
    const statusByFile = new Map<string, string>();

    for (const pf of prFiles) {
      if (pf.status === 'removed') continue;
      const rel = pf.filename.replace(/\\/g, '/').replace(/^\/+/, '');
      const base = path.posix.basename(rel).toLowerCase();
      if (LOCKFILE_NAMES.has(base)) {
        skipped.lockfile++;
        continue;
      }
      if (base.endsWith('.min.js') || base.endsWith('.min.css') || base.endsWith('.map')) {
        skipped.minified++;
        continue;
      }
      if (isIgnoredPath(rel)) {
        skipped.vendored++;
        continue;
      }
      if (!isScannableFileName(rel)) {
        skipped.binary++;
        continue;
      }
      if (candidateFiles.length >= MAX_PR_FILES) {
        skipped.capExceeded++;
        continue;
      }
      candidateFiles.push({ ...pf, rel });
      addedLinesByFile.set(rel, parsePatchAddedLines(pf.patch));
      statusByFile.set(rel, pf.status);
    }

    const collectedFiles: CollectedFile[] = [];
    const manifests: ManifestFile[] = [];
    let linesScanned = 0;

    for (const pf of candidateFiles) {
      const content = await githubClient.getFileContent(
        job.installationId,
        job.owner,
        job.repo,
        pf.rel,
        job.headSha,
      );
      if (content === null) continue;
      const buf = Buffer.from(content, 'utf8');
      if (buf.length > MAX_FILE_BYTES) {
        skipped.oversized++;
        continue;
      }
      if (hasBinaryNullBytes(buf)) {
        skipped.binary++;
        continue;
      }

      const fileLines = content.split(/\r?\n/).length;
      linesScanned += fileLines;
      collectedFiles.push({
        path: pf.rel,
        content,
        sha256: sha256Text(buf),
        bytes: buf.length,
        lines: fileLines,
        language: detectLanguage(pf.rel),
      });

      const base = path.posix.basename(pf.rel).toLowerCase();
      if (base === 'package.json' || base === 'requirements.txt' || base === 'pyproject.toml') {
        manifests.push({ path: pf.rel, content, kind: base });
      }
    }

    // Load repo rules (AGENTS.md / CLAUDE.md / .auditrules.yaml) at headSha if present
    rulesSandboxDir = await createEphemeralSandbox('codecherry-pr-rules-');
    for (const ruleName of RULE_FILES) {
      const ruleText = await githubClient.getFileContent(
        job.installationId,
        job.owner,
        job.repo,
        ruleName,
        job.headSha,
      );
      if (ruleText !== null && ruleText.length <= 256 * 1024) {
        await fs.writeFile(path.join(rulesSandboxDir, ruleName), ruleText, 'utf8');
      }
    }
    const repoRules = await loadRepoRules(rulesSandboxDir);

    emit({
      type: 'stage',
      stage: 'stage1',
      label: `Running deterministic pre-scan across ${collectedFiles.length} changed file(s)...`,
      percent: 35,
      filesScanned: collectedFiles.length,
      totalFiles: collectedFiles.length,
    });

    // Zero-AI-cost deterministic Stage 1 scanner
    const stage1 = await runStage1Deterministic({
      files: collectedFiles,
      manifests,
      db,
      depth: 'deep',
    });

    // Parse AST for changed files and merge with latest indexed repo graph for cross-repo Blast Radius
    const changedPathSet = new Set(collectedFiles.map((f) => f.path));
    const prevRepoReport = db.getLatestCompletedForRepo(repoId, auditId);
    const priorSymbols = prevRepoReport
      ? db.getSymbolsForScope(repoId, prevRepoReport.commitSha).filter((s) => !changedPathSet.has(s.file))
      : [];
    const priorEdges = prevRepoReport
      ? db.getEdgesForScope(repoId, prevRepoReport.commitSha).filter((e) => !changedPathSet.has(e.fromFile))
      : [];

    const knownPaths = new Set([
      ...changedPathSet,
      ...priorSymbols.map((s) => s.file),
      ...priorEdges.map((e) => e.fromFile),
      ...priorEdges.map((e) => e.toFile),
    ]);

    const allSymbols: CodeSymbol[] = [...priorSymbols];
    const allEdges: CodeEdge[] = [...priorEdges];
    const prChunks: CodeChunk[] = [];
    for (const file of collectedFiles) {
      const ast = parseFileAst(file, knownPaths);
      for (const s of ast.symbols) allSymbols.push({ ...s, repoId, commitSha: job.headSha });
      for (const e of ast.edges) allEdges.push({ ...e, repoId, commitSha: job.headSha });
      for (const c of chunkFileByAst(file, ast.symbols)) {
        prChunks.push({ ...c, repoId, commitSha: job.headSha });
      }
    }

    // Zero-AI-cost "AI Slop" checks on changed files only
    const slopFindings = scanForAiSlop({ files: collectedFiles, symbols: allSymbols.filter((s) => changedPathSet.has(s.file)) });

    // Compute entrypoint reachability across the combined graph
    const reachMap = computeEntrypointReachability({
      files: collectedFiles,
      symbols: allSymbols,
      edges: allEdges,
    });

    const rawCandidates = [...stage1.findings, ...slopFindings]
      // Restrict findings strictly to changed lines (plus newly added files / truncated patches)
      .filter((f) => {
        const added = addedLinesByFile.get(f.file) ?? new Set<number>();
        const st = statusByFile.get(f.file) ?? 'modified';
        return nearAddedLine(added, f.line, st);
      })
      .map((cand) => {
        const enclosing = allSymbols.find(
          (s) => s.file === cand.file && cand.line >= s.startLine && cand.line <= s.endLine,
        );
        const symbolName = cand.symbol || enclosing?.name;
        const symbolSig = cand.symbolSignature || enclosing?.signature || '';
        const reach = reachMap.get(cand.file);
        const suppressionHash = computeSuppressionHash({
          file: cand.file,
          ruleId: cand.ruleId,
          symbolSignature: symbolSig || symbolName,
        });
        return {
          ...cand,
          symbol: symbolName,
          symbolSignature: symbolSig,
          reachability: reach?.status ?? ('INTERNAL_REACHABLE' as const),
          entryPoints: reach?.entryPoints ?? [],
          suppressionHash,
        };
      });

    // Suppress Team Memory ("Dismiss & Learn") + repo rules (.auditrules.yaml)
    const dismissedByRepo = db.getDismissedHashesForRepo(repoId);
    let suppressedCount = 0;
    const unsuppressed = rawCandidates.filter((c) => {
      if (dismissedByRepo.has(c.suppressionHash)) {
        suppressedCount++;
        return false;
      }
      if (repoRules.ignoredRuleIds.has(c.ruleId.toLowerCase())) {
        suppressedCount++;
        return false;
      }
      if (
        repoRules.ignoredPathPrefixes.some((pref) =>
          c.file.toLowerCase().startsWith(pref.toLowerCase()),
        )
      ) {
        suppressedCount++;
        return false;
      }
      return true;
    });

    emit({
      type: 'stage',
      stage: 'stage4',
      label: 'Running reachability triage, Blast Radius scoring & prompt synthesis...',
      percent: 70,
    });

    // LLM reachability verification (dead-code pruning first to protect API credits)
    const reachVerified = await verifyReachabilityWithLlm({
      findings: unsuppressed,
      repoRules,
      llmConfig,
      telemetry,
    });

    // Whole-codebase Blast Radius & Merge Risk Score (0-100) + Mermaid flowchart
    const graphResult = buildWholeCodebaseGraph({
      files: collectedFiles,
      symbols: allSymbols,
      edges: allEdges,
      findings: reachVerified.verifiedFindings,
    });

    const enrichedCandidates = reachVerified.verifiedFindings.map((f) => {
      const blast = graphResult.blastByFile.get(f.file);
      const semanticStack = blast?.stack ?? classifySemanticStack(f.file, f.category);
      const findingRiskScore = computeFindingRiskScore({ finding: f, blast });
      return {
        ...f,
        blastRadiusCount: blast?.downstreamFiles.length ?? 0,
        blastRadiusFiles: blast?.downstreamFiles.slice(0, 15) ?? [],
        findingRiskScore,
        semanticStack,
      };
    });

    const synthesized = runPass3Synthesis({
      candidates: enrichedCandidates,
      falsePositiveKeys: new Set(),
      confidenceOverrides: new Map(),
      repoGuidance: repoRules.customGuidance,
    });

    // Union of affected downstream files across changed files & findings
    const blastSet = new Set<string>();
    for (const file of collectedFiles) {
      for (const ds of graphResult.blastByFile.get(file.path)?.downstreamFiles ?? []) {
        blastSet.add(ds);
      }
    }
    for (const f of synthesized.findings) {
      for (const ds of f.blastRadiusFiles ?? []) blastSet.add(ds);
    }
    const blastRadiusFiles = [...blastSet].sort();

    // Persist complete report in Secondread DB (zero mock data)
    const now = new Date().toISOString();
    const skippedTotal =
      skipped.lockfile + skipped.vendored + skipped.binary + skipped.minified + skipped.oversized + skipped.capExceeded;
    const notes: string[] = [
      `GitHub PR #${job.prNumber} on ${job.repoFullName} (${job.headSha.slice(0, 7)}) — scanned ${collectedFiles.length} changed file(s), skipped ${skippedTotal}.`,
      ...(repoRules.sources.length > 0 ? [`Loaded repo rules: ${repoRules.sources.join(', ')}`] : []),
      ...(suppressedCount > 0 ? [`Suppressed ${suppressedCount} finding(s) via Dismiss & Learn / repo rules.`] : []),
      ...(reachVerified.filteredUnreachableCount > 0
        ? [`Filtered ${reachVerified.filteredUnreachableCount} unreachable dead-code finding(s).`]
        : []),
      ...stage1.notes,
      ...telemetry.notes,
    ];

    const finalReport: AuditReport = {
      ...existing,
      repoId,
      commitSha: job.headSha,
      baseSha: job.baseSha ?? null,
      mode: 'diff',
      status: skipped.capExceeded > 0 ? 'partial' : 'completed',
      sourceLabel: `${job.repoFullName}#${job.prNumber}`,
      repoUrl: `https://github.com/${job.repoFullName}`,
      filesScanned: collectedFiles.length,
      linesScanned,
      cacheHits: stage1.cacheHits,
      cacheMisses: stage1.cacheMisses,
      cacheHitRatio:
        collectedFiles.length > 0 ? Number((stage1.cacheHits / collectedFiles.length).toFixed(4)) : 0,
      isPartial: skipped.capExceeded > 0,
      skippedBreakdown: skipped,
      score: synthesized.score,
      mergeRiskScore: graphResult.summary.mergeRiskScore,
      blastRadiusSummary: graphResult.summary,
      architectureMermaid: graphResult.mermaidFlowchart,
      repoRulesLoaded: repoRules.sources,
      suppressedCount,
      unreachableFilteredCount: reachVerified.filteredUnreachableCount,
      verdict: synthesized.verdict,
      totalFixUsd: synthesized.totalFixUsd,
      counts: synthesized.counts,
      findings: synthesized.findings,
      notes,
      verificationSummary: null,
      llmTelemetry: telemetry,
      symbolsCount: allSymbols.length,
      edgesCount: allEdges.length,
      chunksCount: prChunks.length,
      updatedAt: now,
      completedAt: now,
    };

    db.updateRun(finalReport);
    db.saveFindings(auditId, synthesized.findings);
    db.replaceIndexForScope(repoId, job.headSha, allSymbols, allEdges, prChunks);

    // 1. Idempotently create or PATCH the single PR Summary Comment
    const skippedNote =
      skippedTotal > 0
        ? `Skipped ${skippedTotal} non-code/ignored file(s) (${skipped.lockfile} lockfile, ${skipped.vendored} vendored, ${skipped.binary} binary/non-scannable, ${skipped.minified} minified, ${skipped.oversized} oversized, ${skipped.capExceeded} over cap)`
        : undefined;

    const summaryBody = buildPrSummaryMarkdown({
      repoFullName: job.repoFullName,
      prNumber: job.prNumber,
      headSha: job.headSha,
      riskScore: finalReport.mergeRiskScore,
      blastRadiusFiles,
      findings: synthesized.findings,
      scannedFiles: collectedFiles.length,
      skippedNote,
      rulesLoaded: repoRules.sources,
      suppressedCount,
      unreachableFiltered: reachVerified.filteredUnreachableCount,
      mermaid: graphResult.mermaidFlowchart,
      llmStatus: telemetry.llmStatus,
    });

    const knownCommentId = githubStore.getLatestSummaryCommentId(job.repoFullName, job.prNumber);
    const { commentId } = await githubClient.upsertSummaryComment({
      installationId: job.installationId,
      owner: job.owner,
      repo: job.repo,
      prNumber: job.prNumber,
      body: summaryBody,
      marker: PR_SUMMARY_MARKER,
      knownCommentId,
    });

    // 2. Post inline review comments strictly on exact added lines (deduped across pushes)
    const postedFps = githubStore.getPostedInlineFingerprints(job.repoFullName, job.prNumber);
    const inlineComments: ReviewComment[] = [];
    const newFps: string[] = [];
    for (const f of synthesized.findings) {
      if (inlineComments.length >= MAX_INLINE_COMMENTS) break;
      if (postedFps.has(f.fingerprint)) continue;
      const added = addedLinesByFile.get(f.file);
      if (!added || !added.has(f.line)) continue;
      inlineComments.push({
        path: f.file,
        line: f.line,
        side: 'RIGHT',
        body: buildInlineCommentBody(f),
      });
      newFps.push(f.fingerprint);
    }

    if (inlineComments.length > 0) {
      await githubClient.createReview({
        installationId: job.installationId,
        owner: job.owner,
        repo: job.repo,
        prNumber: job.prNumber,
        headSha: job.headSha,
        body: `CodeCherry found ${inlineComments.length} reachable issue${inlineComments.length === 1 ? '' : 's'} on changed lines.`,
        comments: inlineComments,
      });
      githubStore.recordInlineFingerprints(job.repoFullName, job.prNumber, newFps);
    }

    // 3. Finalize GitHub Check Run
    const conclusion = conclusionForRun(synthesized.findings, finalReport.mergeRiskScore);
    const checkTitle =
      conclusion === 'action_required'
        ? `Merge Risk ${finalReport.mergeRiskScore}/100 — ${synthesized.findings.length} finding(s) require attention`
        : conclusion === 'neutral'
          ? `Merge Risk ${finalReport.mergeRiskScore}/100 — ${synthesized.findings.length} non-blocking finding(s)`
          : `Merge Risk ${finalReport.mergeRiskScore}/100 — No reachable issues found`;

    await githubClient.updateCheckRun(job.installationId, job.owner, job.repo, checkRunId, {
      headSha: job.headSha,
      status: 'completed',
      conclusion,
      title: checkTitle,
      summary: `Scanned ${collectedFiles.length} changed file(s) · Blast Radius: ${blastRadiusFiles.length} downstream file(s) · ${synthesized.findings.length} confirmed finding(s).`,
    });

    githubStore.updateRun(job.runId, {
      status: 'completed',
      riskScore: finalReport.mergeRiskScore,
      summaryCommentId: commentId,
      checkRunId,
      findingsCount: synthesized.findings.length,
      blastRadiusCount: blastRadiusFiles.length,
      reportJson: JSON.stringify(finalReport),
      errorMessage: null,
    });

    emit({
      type: 'complete',
      stage: 'complete',
      label: `GitHub PR #${job.prNumber} audit complete`,
      percent: 100,
      filesScanned: finalReport.filesScanned,
      totalFiles: finalReport.filesScanned,
      cacheHitRatio: finalReport.cacheHitRatio,
      report: finalReport,
    });

    safeLog('info', `Completed PR audit ${job.repoFullName}#${job.prNumber}`, {
      headSha: job.headSha.slice(0, 7),
      riskScore: finalReport.mergeRiskScore,
      findings: synthesized.findings.length,
      blastRadius: blastRadiusFiles.length,
      conclusion,
      commentId,
    });
  } catch (err) {
    const msg = scrubSecrets(err instanceof Error ? err.message : 'PR audit failed.');
    githubStore.updateRun(job.runId, {
      status: 'failed',
      errorMessage: msg,
    });
    if (checkRunId !== null) {
      try {
        await githubClient.updateCheckRun(job.installationId, job.owner, job.repo, checkRunId, {
          headSha: job.headSha,
          status: 'completed',
          conclusion: 'failure',
          title: 'CodeCherry PR audit failed',
          summary: `Scan failed: ${msg.slice(0, 240)}`,
        });
      } catch {
        // ignore secondary Check Run failure while propagating original error
      }
    }
    throw err;
  } finally {
    if (rulesSandboxDir) {
      await cleanupSandbox(rulesSandboxDir);
    }
  }
}
