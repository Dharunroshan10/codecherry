import { collectWorkspaceFiles, DEFAULT_MAX_FILES } from '../ingestion/fileCollector.ts';
import {
  clonePublicGitRepo,
  getGitDiffHunks,
  inspectLocalGitRepo,
  type GitWorkspaceInfo,
} from '../ingestion/gitIngestor.ts';
import { computeSuppressionHash, loadRepoRules } from '../ingestion/repoRulesLoader.ts';
import { cleanupSandbox } from '../security/archiveSandbox.ts';
import { safeLog, scrubSecrets } from '../security/logScrubber.ts';
import {
  isPathAllowedByRoe,
  loadRoePolicyFromFiles,
  summarizeRoePolicy,
} from '../security/roePolicy.ts';
import { issueTrustCertificate } from '../security/trustCertificate.ts';
import {
  computeEntrypointReachability,
  scanForAiSlop,
  verifyReachabilityWithLlm,
} from '../stage1/aiSlopAndReachability.ts';
import { runStage1Deterministic } from '../stage1/index.ts';
import { parseFileAst } from '../stage2/astParser.ts';
import { buildAttackChains } from '../stage2/attackChainBuilder.ts';
import {
  buildWholeCodebaseGraph,
  classifySemanticStack,
  computeFindingRiskScore,
} from '../stage2/blastRadius.ts';
import { chunkFileByAst } from '../stage2/chunker.ts';
import { syncChunksToPgVector } from '../stage2/pgvectorStore.ts';
import { correlateRuntimeToStatic } from '../stage3/correlator.ts';
import { runStage3WebProber } from '../stage3/webProber.ts';
import { HybridRpmTpmLimiter } from '../queue/redisLimiter.ts';
import { ProductionLedger } from '../storage/productionLedger.ts';
import { runTwoLayerHybridEngine } from '../stage4/hybridPipeline.ts';
import { LlmGateway } from '../stage4/llmGateway.ts';
import { detectLlmConfig } from '../stage4/llmRouter.ts';
import { runPass2Architecture } from '../stage4/pass2Architecture.ts';
import { runPass3Synthesis } from '../stage4/pass3Synthesis.ts';
import { runDeterministicNegativeControlVerifier } from '../stage4/specialistPipeline.ts';
import { attachVerifiedVaccinePatches } from '../vaccine/vaccineEngine.ts';
import type { AuditDatabase } from '../storage/database.ts';
import { computeVerificationDiff } from '../storage/diffEngine.ts';
import type {
  AuditEventPayload,
  AuditMode,
  AuditReport,
  AuditStartRequest,
  CodeChunk,
  CodeEdge,
  CodeSymbol,
  LlmTelemetry,
  NormalizedFinding,
} from '../types.ts';

export type EmitFn = (
  event: Omit<AuditEventPayload, 'seq' | 'auditId' | 'timestamp'>,
) => void;

export async function executeAuditPipeline(
  db: AuditDatabase,
  auditId: string,
  req: AuditStartRequest,
  emit: EmitFn,
  options?: { gateway?: LlmGateway; userId?: string },
): Promise<void> {
  let workspace: GitWorkspaceInfo | null = null;
  let cleanupDir: string | null = null;

  const existing = db.getReport(auditId);
  if (!existing) throw new Error(`Audit record not found: ${auditId}`);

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
    notes:
      llmConfig.provider === 'none'
        ? ['No LLM API key configured — deterministic static, AST cross-file, and tool-targeted prompt synthesis ran in full.']
        : [],
  };

  const notes: string[] = [];
  let mode: AuditMode = existing.mode;
  let repoId = existing.repoId;
  let commitSha = existing.commitSha;
  let baseSha: string | null = req.baseSha ?? null;
  let sourceLabel = existing.sourceLabel;

  const markRunning = (percent: number, label: string, stage: string) => {
    db.updateRun({
      ...existing,
      repoId,
      commitSha,
      baseSha,
      mode,
      sourceLabel,
      status: 'running',
      updatedAt: new Date().toISOString(),
    });
    emit({ type: 'stage', stage, label, percent });
  };

  try {
    markRunning(6, 'Preparing isolated workspace...', 'ingestion');

    if (req.uploadedDir) {
      cleanupDir = req.uploadedDir;
      workspace = {
        workspaceDir: req.uploadedDir,
        shouldCleanup: true,
        repoId: existing.repoId,
        commitSha: existing.commitSha,
        branch: 'upload',
        sourceLabel: req.sourceLabel || existing.sourceLabel,
      };
    } else if (req.localRepoPath) {
      workspace = await inspectLocalGitRepo(req.localRepoPath);
      repoId = workspace.repoId;
      commitSha = workspace.commitSha;
      sourceLabel = req.sourceLabel || workspace.sourceLabel;
    } else if (req.repoUrl) {
      emit({
        type: 'progress',
        stage: 'ingestion',
        label: `Cloning ${scrubSecrets(req.repoUrl)}...`,
        percent: 10,
      });
      workspace = await clonePublicGitRepo({
        repoUrl: req.repoUrl,
        gitRef: req.gitRef,
        baseSha: req.baseSha,
      });
      cleanupDir = workspace.shouldCleanup ? workspace.workspaceDir : null;
      repoId = workspace.repoId;
      commitSha = workspace.commitSha;
      sourceLabel = req.sourceLabel || workspace.sourceLabel;
    }

    // Determine previous completed audit for incremental diffing & verification loop
    const previousReport =
      (req.parentAuditId ? db.getReport(req.parentAuditId) : null) ??
      db.getLatestCompletedForRepo(repoId, auditId);

    // Check PR / Commit Diff Mode
    let diffChangedFiles: string[] = [];
    if (workspace && !baseSha && previousReport && previousReport.commitSha && previousReport.commitSha !== commitSha && req.mode !== 'full') {
      baseSha = previousReport.commitSha;
    }

    if (workspace && baseSha && baseSha !== commitSha && req.mode !== 'full') {
      try {
        const diffResult = await getGitDiffHunks(workspace.workspaceDir, baseSha, commitSha);
        if (diffResult.changedFiles.length > 0) {
          diffChangedFiles = diffResult.changedFiles;
          mode = 'diff';
          notes.push(`PR/Commit Diff Mode active (${baseSha.slice(0, 7)}..${commitSha.slice(0, 7)}): deep-auditing ${diffChangedFiles.length} changed file(s) (${diffResult.hunks.length} hunk${diffResult.hunks.length === 1 ? '' : 's'}) + 1-hop context graph.`);
        }
      } catch (err) {
        notes.push(`Diff lookup unavailable (${err instanceof Error ? err.message.slice(0, 80) : 'git diff failed'}) — running full SHA-cached scan.`);
      }
    }

    let collectedFiles: Awaited<ReturnType<typeof collectWorkspaceFiles>>['files'] = [];
    let manifests: Awaited<ReturnType<typeof collectWorkspaceFiles>>['manifests'] = [];
    let skipped = existing.skippedBreakdown;
    let isPartial = false;
    let allSymbols: CodeSymbol[] = [];
    let allEdges: CodeEdge[] = [];
    let allChunks: CodeChunk[] = [];
    let stage1Findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];
    let cacheHits = 0;
    let cacheMisses = 0;
    let cacheHitRatio = 0;
    let linesScanned = 0;

    if (workspace) {
      emit({
        type: 'stage',
        stage: 'collecting',
        label: 'Filtering files (.gitignore, binaries, lockfiles, 500KB cap)...',
        percent: 16,
      });

      const collection = await collectWorkspaceFiles(workspace.workspaceDir, {
        maxFiles: req.maxFiles ?? DEFAULT_MAX_FILES,
      });
      collectedFiles = collection.files;
      manifests = collection.manifests;
      skipped = collection.skipped;
      isPartial = collection.isPartial;
      linesScanned = collectedFiles.reduce((acc, f) => acc + f.lines, 0);

      if (isPartial) {
        notes.push(`Repository hit the ${req.maxFiles ?? DEFAULT_MAX_FILES}-file budget — persisted partial report (${skipped.capExceeded} files beyond cap skipped).`);
      }

      emit({
        type: 'progress',
        stage: 'stage1',
        label: `Stage 1: Running secret, SAST & dependency scanners across ${collectedFiles.length} file(s)...`,
        percent: 24,
        filesScanned: 0,
        totalFiles: collectedFiles.length,
        cacheHitRatio: 0,
      });

      const stage1 = await runStage1Deterministic({
        files: collectedFiles,
        manifests,
        db,
        depth: req.depth,
        onProgress: (processed, total, currentFile, ratio) => {
          emit({
            type: 'progress',
            stage: 'stage1',
            label: `Stage 1: Static scan (${processed}/${total} files)`,
            percent: 24 + Math.round((processed / Math.max(1, total)) * 24),
            filesScanned: processed,
            totalFiles: total,
            cacheHitRatio: Number(ratio.toFixed(3)),
            currentFile,
          });
        },
      });

      stage1Findings = stage1.findings;
      cacheHits = stage1.cacheHits;
      cacheMisses = stage1.cacheMisses;
      cacheHitRatio =
        collectedFiles.length > 0 ? Number((cacheHits / collectedFiles.length).toFixed(4)) : 0;
      notes.push(...stage1.notes);

      // Stream top deterministic hits as partial findings over SSE immediately
      for (const hit of stage1Findings.slice(0, 6)) {
        emit({
          type: 'finding',
          stage: 'stage1',
          finding: { ...hit, rank: 0, verificationStatus: 'NEW' },
        });
      }

      // Stage 2 — AST Parsing, Context Graph & Hybrid BM25+Vector Index
      emit({
        type: 'stage',
        stage: 'stage2',
        label: `Stage 2: Building AST symbol graph & hybrid index (${collectedFiles.length} files)...`,
        percent: 52,
        filesScanned: collectedFiles.length,
        totalFiles: collectedFiles.length,
        cacheHitRatio,
      });

      const knownPaths = new Set(collectedFiles.map((f) => f.path));
      const findingsByFile = new Map<string, Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>>>();
      for (const f of stage1Findings) {
        const list = findingsByFile.get(f.file) ?? [];
        list.push(f);
        findingsByFile.set(f.file, list);
      }

      for (let i = 0; i < collectedFiles.length; i++) {
        const file = collectedFiles[i];
        const cached = db.getFileCache(file.sha256);

        if (cached && cached.chunks.length > 0) {
          for (const s of cached.symbols) {
            allSymbols.push({ ...s, repoId, commitSha, file: file.path });
          }
          for (const e of cached.edges) {
            allEdges.push({ ...e, repoId, commitSha, fromFile: file.path });
          }
          for (const c of cached.chunks) {
            allChunks.push({ ...c, repoId, commitSha, file: file.path });
          }
        } else {
          const ast = parseFileAst(file, knownPaths);
          const chunks = chunkFileByAst(file, ast.symbols);

          for (const s of ast.symbols) allSymbols.push({ ...s, repoId, commitSha });
          for (const e of ast.edges) allEdges.push({ ...e, repoId, commitSha });
          for (const c of chunks) allChunks.push({ ...c, repoId, commitSha });

          // Persist AST + chunks + full-depth deterministic findings in SHA-256 content cache
          db.setFileCache({
            sha256: file.sha256,
            language: file.language,
            linesCount: file.lines,
            symbols: ast.symbols,
            edges: ast.edges,
            chunks,
            findings: findingsByFile.get(file.path) ?? [],
          });
        }

        if (i % 80 === 79) {
          emit({
            type: 'progress',
            stage: 'stage2',
            label: `Stage 2: Indexed ${i + 1}/${collectedFiles.length} files`,
            percent: 52 + Math.round(((i + 1) / Math.max(1, collectedFiles.length)) * 18),
            filesScanned: i + 1,
            totalFiles: collectedFiles.length,
            cacheHitRatio,
            currentFile: file.path,
          });
          await new Promise((r) => setImmediate(r));
        }
      }

      db.replaceIndexForScope(repoId, commitSha, allSymbols, allEdges, allChunks);
      if (process.env.DATABASE_URL?.trim()) {
        void syncChunksToPgVector(repoId, commitSha, allChunks);
      }
    }

    // Load Repo Rules (AGENTS.md / CLAUDE.md / .auditrules.yaml) if present
    const repoRules = await loadRepoRules(workspace?.workspaceDir);
    if (repoRules.sources.length > 0) {
      notes.push(`Loaded repository rules from: ${repoRules.sources.join(', ')}`);
    }

    // Stage 3 — Live Web Link & Defensive DAST Prober
    let stage3Findings: Array<Omit<NormalizedFinding, 'rank' | 'verificationStatus'>> = [];
    const targetWebUrl = req.url || req.stagingUrl || null;
    if (targetWebUrl) {
      emit({
        type: 'stage',
        stage: 'stage3',
        label: `Stage 3: Probing live app (${scrubSecrets(targetWebUrl)})...`,
        percent: 72,
      });

      const dast = await runStage3WebProber({
        targetUrl: targetWebUrl,
        ownershipToken: req.ownershipToken,
        ssrfOptions: { allowLoopbackForTest: req.allowLoopbackForTest },
      });
      stage3Findings = correlateRuntimeToStatic(dast.findings, allSymbols);
      notes.push(...dast.notes);
      notes.push(`DAST crawled ${dast.pagesCrawled} page(s) and inspected ${dast.bundlesScanned} JS bundle(s).`);
    }

    // Stage 4 — AI Slop Filter, Entrypoint Reachability, Blast Radius Graph & Synthesis
    emit({
      type: 'stage',
      stage: 'stage4',
      label: 'Stage 4: Computing Blast Radius graph, AI Slop checks & reachability filter...',
      percent: 84,
      filesScanned: collectedFiles.length,
      totalFiles: collectedFiles.length,
      cacheHitRatio,
    });

    // Feature 5A: Zero-AI-Cost deterministic "AI Slop" checks (empty catch, unused exports, duplicate helpers, leftover mocks)
    const aiSlopFindings =
      req.depth === 'fast'
        ? []
        : scanForAiSlop({ files: collectedFiles, symbols: allSymbols });

    // Deterministic cross-file architecture checks (auth mismatch, billing idempotency, static-vs-live)
    const pass2 = await runPass2Architecture({
      files: collectedFiles,
      symbols: allSymbols,
      findings: [...stage1Findings, ...stage3Findings],
      llmConfig: { ...llmConfig, provider: 'none' }, // Protect LLM credits: use LLM strictly for reachability below
      telemetry,
    });

    // Map each finding to its enclosing AST symbol + compute Entrypoint Reachability
    const reachMap = computeEntrypointReachability({
      files: collectedFiles,
      symbols: allSymbols,
      edges: allEdges,
    });

    const rawCandidates = [
      ...stage1Findings,
      ...aiSlopFindings,
      ...stage3Findings,
      ...pass2.findings,
    ].map((cand) => {
      const enclosing = allSymbols.find(
        (s) => s.file === cand.file && cand.line >= s.startLine && cand.line <= s.endLine,
      );
      const symbolName = cand.symbol || enclosing?.name;
      const symbolSig = cand.symbolSignature || enclosing?.signature || '';
      const reach = reachMap.get(cand.file);
      const reachability =
        cand.sourceStage === 'stage3_dast'
          ? ('PUBLIC_ENTRYPOINT' as const)
          : reach?.status ?? ('INTERNAL_REACHABLE' as const);
      const suppressionHash = computeSuppressionHash({
        file: cand.file,
        ruleId: cand.ruleId,
        symbolSignature: symbolSig || symbolName,
      });

      return {
        ...cand,
        symbol: symbolName,
        symbolSignature: symbolSig,
        reachability,
        entryPoints:
          cand.sourceStage === 'stage3_dast' ? [cand.file] : (reach?.entryPoints ?? []),
        suppressionHash,
      };
    });

    // Feature 4: Suppress findings matching Team Memory ("Dismiss & Learn") OR .auditrules.yaml
    const dismissedByRepo = db.getDismissedHashesForRepo(repoId);
    let suppressedCount = 0;
    const unsuppressedCandidates = rawCandidates.filter((c) => {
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
    if (suppressedCount > 0) {
      notes.push(`Suppressed ${suppressedCount} finding(s) via Team Memory / repository rules.`);
    }

    // Feature 5B: Deterministic dead-code pruning + Rules of Engagement + Negative-Control Verifier
    const roePolicy = loadRoePolicyFromFiles(collectedFiles);
    let roeBlockedCount = 0;
    const roeFilteredCandidates = unsuppressedCandidates.filter((c) => {
      if (isPathAllowedByRoe(c.file, roePolicy)) return true;
      roeBlockedCount++;
      return false;
    });

    const reachVerified = await verifyReachabilityWithLlm({
      findings: roeFilteredCandidates,
      repoRules,
      llmConfig: { ...llmConfig, provider: 'none' },
      telemetry,
    });
    if (reachVerified.filteredUnreachableCount > 0) {
      notes.push(
        `Filtered ${reachVerified.filteredUnreachableCount} unreachable/dead-code false positive(s) before Layer 2 triage.`,
      );
    }

    const negVerified = runDeterministicNegativeControlVerifier({
      files: collectedFiles,
      symbols: allSymbols,
      findings: reachVerified.verifiedFindings,
    });
    if (negVerified.refutedFindings.length > 0) {
      notes.push(
        `Negative-Control Verifier refuted ${negVerified.refutedFindings.length} mitigated false-positive hit(s).`,
      );
    }

    // Feature 1 & Feature 3: Whole-Codebase Dependency Graph, Blast Radius, Merge Risk Score & Mermaid Diagram
    const graphResult = buildWholeCodebaseGraph({
      files: collectedFiles,
      symbols: allSymbols,
      edges: allEdges,
      findings: negVerified.verifiedFindings,
    });

    const enrichedCandidates = negVerified.verifiedFindings.map((f) => {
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

    // Strict 2-Layer Hybrid Architecture (Layer 1 No-API -> Layer 2 Targeted AI Pass A / B / C Judge)
    const effectivePlanTier: 'free' | 'paid' | 'pro' =
      req.unlockLayer2 || req.planTier === 'paid' || req.planTier === 'pro'
        ? (req.planTier === 'pro' ? 'pro' : 'paid')
        : 'free';
    const targetTool: 'cursor' | 'lovable' | 'bolt' | 'replit' = req.targetTool ?? 'cursor';

    const gateway =
      options?.gateway ??
      new LlmGateway(
        new HybridRpmTpmLimiter({
          maxRpm: Number(process.env.MAX_AI_RPM || 60),
          maxTpm: Number(process.env.MAX_AI_TPM || 120_000),
          maxDailyRequests: Number(process.env.MAX_DAILY_AI_REQUESTS || 5_000),
        }),
        new ProductionLedger(db.db),
      );

    if (effectivePlanTier !== 'free') {
      emit({
        type: 'stage',
        stage: 'stage4',
        label: 'Layer 2 (Pass A/B/C): Triage, logic review, and cross-family verification...',
        percent: 90,
        filesScanned: collectedFiles.length,
        totalFiles: collectedFiles.length,
        cacheHitRatio,
      });
    }

    const hybrid = await runTwoLayerHybridEngine({
      auditId,
      userId: options?.userId,
      planTier: effectivePlanTier,
      targetTool,
      gateway,
      layer1Candidates: enrichedCandidates,
      files: collectedFiles,
      symbols: allSymbols,
      edges: allEdges,
      blastByFile: graphResult.blastByFile,
      targetWebUrl,
      telemetry,
    });

    const vaccined = attachVerifiedVaccinePatches({
      files: collectedFiles,
      symbols: allSymbols,
      findings: hybrid.findings,
    });
    if (vaccined.verifiedCount > 0) {
      notes.push(
        `CodeCherry Vaccine verified ${vaccined.verifiedCount} surgical patch diff(s) via in-memory re-scan.`,
      );
    }

    const synthesized = runPass3Synthesis({
      candidates: vaccined.findings,
      falsePositiveKeys: new Set(),
      confidenceOverrides: new Map(),
      repoGuidance: repoRules.customGuidance,
    });

    const attackChainResult = buildAttackChains({
      files: collectedFiles,
      symbols: allSymbols,
      edges: allEdges,
      blastByFile: graphResult.blastByFile,
      findings: synthesized.findings,
    });

    // Verification Loop — Cross-run Fingerprint Diffing
    let finalFindings = synthesized.findings;
    let verificationSummary = null;
    if (previousReport && previousReport.id !== auditId) {
      const ancestorFixed = db.getAncestorFixedFingerprints(repoId);
      const diff = computeVerificationDiff({
        previousAuditId: previousReport.id,
        currentFindings: finalFindings,
        previousFindings: previousReport.findings.map((f) => ({
          fingerprint: f.fingerprint,
          ruleId: f.ruleId,
          file: f.file,
          title: f.title,
        })),
        ancestorFixedFingerprints: ancestorFixed,
      });
      finalFindings = diff.findings;
      verificationSummary = diff.summary;
    }

    const now = new Date().toISOString();
    const trustCertificate = issueTrustCertificate({
      auditId,
      targetLabel: sourceLabel,
      commitSha,
      score: synthesized.score,
      counts: synthesized.counts,
      attackChainCount: attackChainResult.chains.length,
      verifiedFixesCount: vaccined.verifiedCount,
      issuedAt: now,
    });

    const finalReport: AuditReport = {
      ...existing,
      repoId,
      commitSha,
      baseSha,
      mode,
      status: isPartial ? 'partial' : 'completed',
      sourceLabel,
      filesScanned: collectedFiles.length,
      linesScanned,
      cacheHits,
      cacheMisses,
      cacheHitRatio,
      isPartial,
      skippedBreakdown: skipped,
      score: synthesized.score,
      mergeRiskScore: graphResult.summary.mergeRiskScore,
      blastRadiusSummary: graphResult.summary,
      architectureMermaid: graphResult.mermaidFlowchart,
      attackChains: attackChainResult.chains,
      attackChainMermaid: attackChainResult.mermaid,
      roePolicy: summarizeRoePolicy(roePolicy, roeBlockedCount),
      trustCertificate,
      repoRulesLoaded: repoRules.sources,
      suppressedCount,
      unreachableFilteredCount: reachVerified.filteredUnreachableCount,
      verdict: synthesized.verdict,
      totalFixUsd: synthesized.totalFixUsd,
      counts: synthesized.counts,
      findings: finalFindings,
      notes: [...notes, ...telemetry.notes],
      verificationSummary,
      llmTelemetry: telemetry,
      planTier: effectivePlanTier,
      stage1FindingsJson: hybrid.stage1Findings,
      stage3ReviewedIssues: hybrid.stage3Issues,
      promptVersions: hybrid.promptVersions,
      symbolsCount: allSymbols.length,
      edgesCount: allEdges.length,
      chunksCount: allChunks.length,
      updatedAt: now,
      completedAt: now,
    };

    db.updateRun(finalReport);
    db.saveFindings(auditId, finalFindings);

    emit({
      type: 'complete',
      stage: 'complete',
      label: 'Audit complete',
      percent: 100,
      filesScanned: finalReport.filesScanned,
      totalFiles: finalReport.filesScanned,
      cacheHitRatio: finalReport.cacheHitRatio,
      report: finalReport,
    });

    safeLog('info', `Completed audit ${auditId}`, {
      repoId,
      mode,
      filesScanned: finalReport.filesScanned,
      cacheHitRatio: finalReport.cacheHitRatio,
      findings: finalFindings.length,
      score: finalReport.score,
    });
  } finally {
    if (cleanupDir) {
      await cleanupSandbox(cleanupDir);
    }
  }
}
